//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/png"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")

	procK32GetProcessMemoryInfo = kernel32.NewProc("K32GetProcessMemoryInfo")
	procIsWindowVisible         = user32.NewProc("IsWindowVisible")
	procGetWindowThreadPID      = user32.NewProc("GetWindowThreadProcessId")
	procGetWindowTextLengthW    = user32.NewProc("GetWindowTextLengthW")
	procPostMessageW            = user32.NewProc("PostMessageW")
	procSHGetFileInfoW          = shell32.NewProc("SHGetFileInfoW")
	procDestroyIcon             = user32.NewProc("DestroyIcon")
	procDrawIconEx              = user32.NewProc("DrawIconEx")
	procGetDC                   = user32.NewProc("GetDC")
	procReleaseDC               = user32.NewProc("ReleaseDC")
	procCreateCompatibleDC      = gdi32.NewProc("CreateCompatibleDC")
	procDeleteDC                = gdi32.NewProc("DeleteDC")
	procCreateDIBSection        = gdi32.NewProc("CreateDIBSection")
	procSelectObject            = gdi32.NewProc("SelectObject")
	procDeleteObject            = gdi32.NewProc("DeleteObject")
)

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

func filetimeTicks(ft windows.Filetime) int64 {
	return int64(ft.HighDateTime)<<32 | int64(ft.LowDateTime)
}

// windowedPIDs returns PIDs that own at least one visible titled window,
// plus the window handles per PID (for graceful WM_CLOSE).
// EnumWindows callback is created once: windows.NewCallback slots are a
// finite resource and scans run every few seconds.
var (
	enumMu      sync.Mutex
	enumVisible map[int]bool
	enumHandles map[int][]uintptr
	enumCB      = windows.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		if v, _, _ := procIsWindowVisible.Call(hwnd); v == 0 {
			return 1
		}
		if l, _, _ := procGetWindowTextLengthW.Call(hwnd); l == 0 {
			return 1
		}
		var pid uint32
		procGetWindowThreadPID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if pid != 0 {
			enumVisible[int(pid)] = true
			enumHandles[int(pid)] = append(enumHandles[int(pid)], hwnd)
		}
		return 1
	})
)

func windowedPIDs() (map[int]bool, map[int][]uintptr) {
	enumMu.Lock()
	defer enumMu.Unlock()
	enumVisible = map[int]bool{}
	enumHandles = map[int][]uintptr{}
	windows.EnumWindows(enumCB, nil)
	return enumVisible, enumHandles
}

func currentSession() uint32 {
	var s uint32
	windows.ProcessIdToSessionId(uint32(windows.GetCurrentProcessId()), &s)
	return s
}

// enumerateProcesses lists all processes with exe path, working set,
// creation time, session and window state where access allows.
func enumerateProcesses() []ProcInfo {
	visible, _ := windowedPIDs()
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil
	}
	var out []ProcInfo
	for {
		pid := int(entry.ProcessID)
		p := ProcInfo{
			PID:      pid,
			PPID:     int(entry.ParentProcessID),
			Name:     windows.UTF16ToString(entry.ExeFile[:]),
			Windowed: visible[pid],
		}
		var sess uint32
		if windows.ProcessIdToSessionId(entry.ProcessID, &sess) == nil {
			p.Session = sess
		} else {
			p.Session = 0xFFFFFFFF
		}
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID); err == nil {
			buf := make([]uint16, 1024)
			size := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil && size > 0 {
				p.Exe = windows.UTF16ToString(buf[:size])
			}
			var pmc processMemoryCounters
			pmc.CB = uint32(unsafe.Sizeof(pmc))
			if r, _, _ := procK32GetProcessMemoryInfo.Call(uintptr(h),
				uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.CB)); r != 0 {
				p.RAM = uint64(pmc.WorkingSetSize)
			}
			var created, exit, kern, user windows.Filetime
			if windows.GetProcessTimes(h, &created, &exit, &kern, &user) == nil {
				p.Created = filetimeTicks(created)
			}
			windows.CloseHandle(h)
		}
		out = append(out, p)
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return out
}

// ---------- App icons (best effort, cached) ----------

var iconCache sync.Map // exe path -> data URL ("" if unavailable)

type shFileInfo struct {
	Icon        uintptr
	IconIndex   int32
	Attributes  uint32
	DisplayName [260]uint16
	TypeName    [80]uint16
}

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

func appIconDataURL(exe string) string {
	if exe == "" {
		return ""
	}
	if v, ok := iconCache.Load(exe); ok {
		return v.(string)
	}
	url := extractIconPNG(exe)
	iconCache.Store(exe, url)
	return url
}

func extractIconPNG(exe string) (result string) {
	defer func() {
		if recover() != nil {
			result = ""
		}
	}()
	pathPtr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return ""
	}
	var shfi shFileInfo
	const shgfiIcon = 0x100
	const shgfiLargeIcon = 0x0
	r, _, _ := procSHGetFileInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)), 0,
		uintptr(unsafe.Pointer(&shfi)), unsafe.Sizeof(shfi),
		shgfiIcon|shgfiLargeIcon)
	if r == 0 || shfi.Icon == 0 {
		return ""
	}
	defer procDestroyIcon.Call(shfi.Icon)

	const size = 48
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return ""
	}
	defer procReleaseDC.Call(0, screenDC)
	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	if memDC == 0 {
		return ""
	}
	defer procDeleteDC.Call(memDC)

	var bmi bitmapInfoHeader
	bmi.Size = uint32(unsafe.Sizeof(bmi))
	bmi.Width = size
	bmi.Height = -size // top-down
	bmi.Planes = 1
	bmi.BitCount = 32
	var bits unsafe.Pointer
	bmp, _, _ := procCreateDIBSection.Call(memDC,
		uintptr(unsafe.Pointer(&bmi)), 0,
		uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == nil {
		return ""
	}
	defer procDeleteObject.Call(bmp)
	old, _, _ := procSelectObject.Call(memDC, bmp)
	defer procSelectObject.Call(memDC, old)

	const diNormal = 0x3
	if ok, _, _ := procDrawIconEx.Call(memDC, 0, 0, shfi.Icon, size, size, 0, 0, diNormal); ok == 0 {
		return ""
	}
	raw := unsafe.Slice((*byte)(bits), size*size*4)
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	anyAlpha := false
	for i := 0; i < size*size; i++ {
		b, g, rr, a := raw[i*4], raw[i*4+1], raw[i*4+2], raw[i*4+3]
		if a != 0 {
			anyAlpha = true
		}
		img.Pix[i*4+0] = rr
		img.Pix[i*4+1] = g
		img.Pix[i*4+2] = b
		img.Pix[i*4+3] = a
	}
	if !anyAlpha {
		// Some icons draw without alpha; treat non-black as opaque.
		for i := 0; i < size*size; i++ {
			if img.Pix[i*4] != 0 || img.Pix[i*4+1] != 0 || img.Pix[i*4+2] != 0 {
				img.Pix[i*4+3] = 255
			}
		}
	}
	var buf bytes.Buffer
	if png.Encode(&buf, img) != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// ---------- Closing apps ----------

type CloseRequestApp struct {
	Key  string   `json:"key"`
	Name string   `json:"name"`
	PIDs []PIDRef `json:"pids"`
}

type CloseResult struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Msg  string `json:"msg"`
	RAM  uint64 `json:"ram"`
}

func processAlive(pid int, created int64) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if created != 0 {
		var c, e, k, u windows.Filetime
		if windows.GetProcessTimes(h, &c, &e, &k, &u) == nil && filetimeTicks(c) != created {
			return false // PID was reused by a different process
		}
	}
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

func terminate(pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 0)
}

// closeApps re-validates every request against a fresh enumeration:
// protected/whitelisted apps are refused even if the frontend asked, and
// each PID must still be the same process (creation time match).
func closeApps(req []CloseRequestApp, force bool, whitelist []string) []CloseResult {
	procs := enumerateProcesses()
	session := currentSession()
	groups := groupProcesses(procs, int(windows.GetCurrentProcessId()), session, whitelist)
	byKey := map[string]*AppGroup{}
	for i := range groups {
		byKey[groups[i].Key] = &groups[i]
	}
	_, winHandles := windowedPIDs()

	results := make([]CloseResult, 0, len(req))
	for _, r := range req {
		res := CloseResult{Name: r.Name}
		g, ok := byKey[r.Key]
		if !ok {
			res.OK = true
			res.Msg = "Already closed"
			results = append(results, res)
			continue
		}
		res.Name = g.Name
		res.RAM = g.RAM
		if g.Status == StatusProtected {
			res.Msg = "Protected — not closed"
			results = append(results, res)
			continue
		}
		// Only PIDs that are still members of this group AND match the
		// creation time the frontend saw (or the fresh scan) may be closed.
		wantCreated := map[int]int64{}
		for _, p := range r.PIDs {
			wantCreated[p.PID] = p.Created
		}
		var targets []PIDRef
		for _, p := range g.PIDs {
			if wc, seen := wantCreated[p.PID]; seen && wc != 0 && p.Created != 0 && wc != p.Created {
				continue // PID reused since scan; skip it
			}
			targets = append(targets, p)
		}
		if len(targets) == 0 {
			res.OK = true
			res.Msg = "Already closed"
			results = append(results, res)
			continue
		}

		closed := 0
		var errs []string
		if force {
			for _, t := range targets {
				if err := terminate(t.PID); err != nil {
					errs = append(errs, fmt.Sprintf("PID %d: %v", t.PID, err))
				} else {
					closed++
				}
			}
		} else {
			// Graceful: WM_CLOSE to windowed processes first.
			windowed := map[int]bool{}
			for _, t := range targets {
				if hwnds := winHandles[t.PID]; len(hwnds) > 0 {
					windowed[t.PID] = true
					for _, hwnd := range hwnds {
						procPostMessageW.Call(hwnd, 0x0010 /* WM_CLOSE */, 0, 0)
					}
				}
			}
			if len(windowed) > 0 {
				deadline := time.Now().Add(2500 * time.Millisecond)
				for time.Now().Before(deadline) {
					anyAlive := false
					for pid := range windowed {
						if processAlive(pid, wantCreated[pid]) {
							anyAlive = true
							break
						}
					}
					if !anyAlive {
						break
					}
					time.Sleep(150 * time.Millisecond)
				}
			}
			for _, t := range targets {
				if !processAlive(t.PID, t.Created) {
					closed++
					continue
				}
				if windowed[t.PID] {
					// Still open after WM_CLOSE: likely asking to save.
					// Without Force we leave it alone.
					errs = append(errs, "still open (may be asking to save — use Force close)")
					continue
				}
				if err := terminate(t.PID); err != nil {
					errs = append(errs, fmt.Sprintf("PID %d: %v", t.PID, err))
				} else {
					closed++
				}
			}
		}
		// Brief settle so the refresh reflects reality.
		time.Sleep(250 * time.Millisecond)
		still := 0
		for _, t := range targets {
			if processAlive(t.PID, t.Created) {
				still++
			}
		}
		switch {
		case still == 0:
			res.OK = true
			if closed <= 1 {
				res.Msg = "Closed"
			} else {
				res.Msg = fmt.Sprintf("Closed %d processes", closed)
			}
		case closed > 0:
			res.Msg = fmt.Sprintf("Closed %d, %d still running", closed, still)
			if len(errs) > 0 {
				res.Msg += " — " + strings.Join(uniqueStrings(errs), "; ")
			}
		default:
			res.Msg = "Could not close"
			if len(errs) > 0 {
				res.Msg += " — " + strings.Join(uniqueStrings(errs), "; ")
			}
			if strings.Contains(res.Msg, "Access is denied") {
				res.Msg += " (try running Background Guard as administrator)"
			}
		}
		results = append(results, res)
	}
	return results
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

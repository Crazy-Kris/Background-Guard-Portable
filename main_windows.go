//go:build windows

package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

//go:embed ui.html
var uiHTML string

const appVersion = "1.0.0"

// ---------- Settings persistence (portable first) ----------

func settingsPath() string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		probe := filepath.Join(dir, ".backgroundguard-write-test")
		if f, err := os.Create(probe); err == nil {
			f.Close()
			os.Remove(probe)
			return filepath.Join(dir, "BackgroundGuard.settings.json")
		}
	}
	dir := filepath.Join(os.Getenv("APPDATA"), "BackgroundGuard")
	os.MkdirAll(dir, 0o755)
	return filepath.Join(dir, "settings.json")
}

var (
	settingsMu   sync.Mutex
	settings     Settings
	settingsFile string
)

func loadSettings() Settings {
	settingsFile = settingsPath()
	s := defaultSettings()
	if b, err := os.ReadFile(settingsFile); err == nil {
		if json.Unmarshal(b, &s) != nil {
			os.Rename(settingsFile, settingsFile+".bak")
			s = defaultSettings()
		}
	}
	return sanitizeSettings(s)
}

func saveSettingsLocked() {
	b, err := json.MarshalIndent(settings, "", "  ")
	if err == nil {
		os.WriteFile(settingsFile, b, 0o600)
	}
}

func currentSettings() Settings {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return settings
}

// ---------- Scan cache ----------

type scanTotals struct {
	RAM       uint64 `json:"ram"`
	Apps      int    `json:"apps"`
	Safe      int    `json:"safe"`
	SafeRAM   uint64 `json:"safeRam"`
	Protected int    `json:"protected"`
}

type scanResult struct {
	ScanID int        `json:"scanId"`
	Time   string     `json:"time"`
	User   string     `json:"user"`
	OS     string     `json:"os"`
	Apps   []AppGroup `json:"apps"`
	Totals scanTotals `json:"totals"`
}

var (
	scanMu       sync.Mutex
	scanCache    string
	scanID       int
	scanInFlight bool
	startupCache string
)

func userName() string {
	if u := os.Getenv("USERNAME"); u != "" {
		return u
	}
	return "Local User"
}

func osName() string {
	// RtlGetVersion would give the build; product name is enough for the UI.
	if v := windows.RtlGetVersion(); v != nil && v.BuildNumber >= 22000 {
		return "Windows 11"
	}
	return "Windows 10"
}

func doScan() {
	scanMu.Lock()
	if scanInFlight {
		scanMu.Unlock()
		return
	}
	scanInFlight = true
	scanMu.Unlock()
	defer func() {
		scanMu.Lock()
		scanInFlight = false
		scanMu.Unlock()
	}()

	s := currentSettings()
	procs := enumerateProcesses()
	groups := groupProcesses(procs, int(windows.GetCurrentProcessId()), currentSession(), s.Whitelist)
	entries := listStartupEntries()
	totals := scanTotals{Apps: len(groups)}
	for i := range groups {
		g := &groups[i]
		g.Icon = appIconDataURL(g.Exe)
		if e := matchStartup(*g, entries); e != nil {
			g.Startup = &struct {
				ID      string `json:"id"`
				Enabled bool   `json:"enabled"`
			}{ID: e.ID, Enabled: e.Enabled}
		}
		totals.RAM += g.RAM
		switch g.Status {
		case StatusSafe:
			totals.Safe++
			totals.SafeRAM += g.RAM
		case StatusProtected:
			totals.Protected++
		}
	}
	if groups == nil {
		groups = []AppGroup{}
	}
	scanMu.Lock()
	scanID++
	res := scanResult{
		ScanID: scanID,
		Time:   time.Now().Format("15:04:05"),
		User:   userName(),
		OS:     osName(),
		Apps:   groups,
		Totals: totals,
	}
	if b, err := json.Marshal(res); err == nil {
		scanCache = string(b)
	}
	if b, err := json.Marshal(map[string]any{"entries": entries}); err == nil {
		startupCache = string(b)
	}
	scanMu.Unlock()
}

func kickScan() { go doScan() }

// ---------- Async jobs ----------

var (
	jobsMu sync.Mutex
	jobs   = map[string]string{}
	jobSeq int
)

func startJob(fn func() string) string {
	jobsMu.Lock()
	jobSeq++
	id := fmt.Sprintf("job-%d", jobSeq)
	jobs[id] = `{"done":false}`
	jobsMu.Unlock()
	go func() {
		out := fn()
		jobsMu.Lock()
		jobs[id] = out
		// Keep the map small.
		if len(jobs) > 50 {
			for k := range jobs {
				if k != id {
					delete(jobs, k)
					break
				}
			}
		}
		jobsMu.Unlock()
	}()
	b, _ := json.Marshal(map[string]string{"job": id})
	return string(b)
}

func jobResult(id string) string {
	jobsMu.Lock()
	defer jobsMu.Unlock()
	if v, ok := jobs[id]; ok {
		return v
	}
	return `{"done":true,"ok":false,"msg":"Unknown job"}`
}

// ---------- Window ----------

var (
	procSetProcessDpiAwarenessCtx = user32.NewProc("SetProcessDpiAwarenessContext")
	procGetDpiForSystem           = user32.NewProc("GetDpiForSystem")
	procGetSystemMetrics          = user32.NewProc("GetSystemMetrics")
)

func dpiScale() float64 {
	if procGetDpiForSystem.Find() == nil {
		if dpi, _, _ := procGetDpiForSystem.Call(); dpi >= 72 && dpi <= 480 {
			return float64(dpi) / 96.0
		}
	}
	return 1.0
}

func scaled(v int, s float64) int { return int(float64(v)*s + 0.5) }

func main() {
	settingsMu.Lock()
	settings = loadSettings()
	settingsMu.Unlock()

	if procSetProcessDpiAwarenessCtx.Find() == nil {
		procSetProcessDpiAwarenessCtx.Call(^uintptr(3)) // PER_MONITOR_AWARE_V2
	}
	// Single instance: second launch focuses the first window.
	mutex, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("BackgroundGuard-SingleInstance"))
	if err == nil && windows.GetLastError() == windows.ERROR_ALREADY_EXISTS {
		if hwnd, _, _ := user32.NewProc("FindWindowW").Call(0,
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Background Guard")))); hwnd != 0 {
			user32.NewProc("ShowWindow").Call(hwnd, 9) // SW_RESTORE
			user32.NewProc("SetForegroundWindow").Call(hwnd)
		}
		return
	}
	if mutex != 0 {
		defer windows.CloseHandle(mutex)
	}

	scale := dpiScale()
	width, height := scaled(1600, scale), scaled(900, scale)
	if sw, _, _ := procGetSystemMetrics.Call(0); sw > 0 && int(sw) < width {
		width = int(sw) - 40
	}
	if sh, _, _ := procGetSystemMetrics.Call(1); sh > 0 && int(sh) < height {
		height = int(sh) - 60
	}

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug: false,
		WindowOptions: webview2.WindowOptions{
			Title:  "Background Guard",
			Width:  uint(width),
			Height: uint(height),
			Center: true,
		},
	})
	if w == nil {
		windows.MessageBox(0,
			windows.StringToUTF16Ptr("Microsoft Edge WebView2 Runtime is required.\nDownload it free from microsoft.com/edge/webview2 and reopen Background Guard."),
			windows.StringToUTF16Ptr("Background Guard"),
			windows.MB_OK|windows.MB_ICONWARNING)
		return
	}
	defer w.Destroy()
	w.SetSize(scaled(1180, scale), scaled(700, scale), webview2.HintMin)

	// --- Binds: all fast; slow work runs in goroutines, JS polls jobs. ---
	w.Bind("bgUser", func() string {
		b, _ := json.Marshal(map[string]string{"user": userName(), "os": osName(), "version": appVersion})
		return string(b)
	})
	w.Bind("bgScan", func(force bool) string {
		scanMu.Lock()
		cache := scanCache
		scanMu.Unlock()
		if force || cache == "" {
			kickScan()
		}
		if cache == "" {
			return `{"scanId":0,"apps":[],"totals":{"ram":0,"apps":0,"safe":0,"safeRam":0,"protected":0}}`
		}
		return cache
	})
	w.Bind("bgStartup", func(force bool) string {
		scanMu.Lock()
		cache := startupCache
		scanMu.Unlock()
		if force || cache == "" {
			kickScan()
		}
		if cache == "" {
			return `{"entries":[]}`
		}
		return cache
	})
	w.Bind("bgClose", func(reqJSON string) string {
		var req struct {
			Apps  []CloseRequestApp `json:"apps"`
			Force bool              `json:"force"`
		}
		if json.Unmarshal([]byte(reqJSON), &req) != nil || len(req.Apps) == 0 {
			return `{"job":""}`
		}
		return startJob(func() string {
			results := closeApps(req.Apps, req.Force, currentSettings().Whitelist)
			// Record recent activity.
			settingsMu.Lock()
			for _, r := range results {
				settings.Recent = append([]RecentItem{{
					Time: time.Now().Format("15:04"), Name: r.Name,
					OK: r.OK, Msg: r.Msg, RAM: r.RAM,
				}}, settings.Recent...)
			}
			settings = sanitizeSettings(settings)
			saveSettingsLocked()
			settingsMu.Unlock()
			kickScan()
			b, _ := json.Marshal(map[string]any{"done": true, "results": results})
			return string(b)
		})
	})
	w.Bind("bgSetStartup", func(reqJSON string) string {
		var req struct {
			ID      string `json:"id"`
			Enabled bool   `json:"enabled"`
		}
		if json.Unmarshal([]byte(reqJSON), &req) != nil || req.ID == "" {
			return `{"job":""}`
		}
		return startJob(func() string {
			ok, msg := setStartupEnabled(req.ID, req.Enabled)
			kickScan()
			b, _ := json.Marshal(map[string]any{"done": true, "ok": ok, "msg": msg})
			return string(b)
		})
	})
	w.Bind("bgDisableStartup", func(reqJSON string) string {
		var req struct {
			Keys []string `json:"keys"`
		}
		if json.Unmarshal([]byte(reqJSON), &req) != nil || len(req.Keys) == 0 {
			return `{"job":""}`
		}
		return startJob(func() string {
			results := disableStartupForApps(req.Keys, currentSettings().Whitelist)
			kickScan()
			b, _ := json.Marshal(map[string]any{"done": true, "results": results})
			return string(b)
		})
	})
	w.Bind("bgJob", func(id string) string { return jobResult(id) })
	w.Bind("bgSettings", func() string {
		b, _ := json.Marshal(currentSettings())
		return string(b)
	})
	w.Bind("bgSaveSettings", func(sJSON string) string {
		var s Settings
		if json.Unmarshal([]byte(sJSON), &s) == nil {
			settingsMu.Lock()
			// Recent activity is owned by the backend; keep ours.
			s.Recent = settings.Recent
			settings = sanitizeSettings(s)
			saveSettingsLocked()
			settingsMu.Unlock()
			kickScan() // whitelist may have changed classification
		}
		return "{}"
	})

	kickScan()
	w.SetHtml(uiHTML)
	w.Run()
}

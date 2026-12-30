//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
const runKey32Path = `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`
const approvedRunPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
const approvedFolderPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder`

type regSource struct {
	idPrefix   string
	root       registry.Key
	runPath    string
	approved   string
	label      string
	needsAdmin bool
}

var regSources = []regSource{
	{"hkcu", registry.CURRENT_USER, runKeyPath, approvedRunPath, "HKCU Run", false},
	{"hklm", registry.LOCAL_MACHINE, runKeyPath, approvedRunPath, "HKLM Run", true},
	{"hklm32", registry.LOCAL_MACHINE, runKey32Path, approvedRunPath, "HKLM Run (32-bit)", true},
}

func readApproved(root registry.Key, path string) map[string][]byte {
	out := map[string][]byte{}
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return out
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return out
	}
	for _, n := range names {
		if b, _, err := k.GetBinaryValue(n); err == nil {
			out[n] = b
		}
	}
	return out
}

func expandEnv(s string) string {
	return os.ExpandEnv(s)
}

func listStartupEntries() []StartupEntry {
	var entries []StartupEntry
	seen := map[string]bool{}
	for _, src := range regSources {
		k, err := registry.OpenKey(src.root, src.runPath, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadValueNames(-1)
		approved := readApproved(src.root, src.approved)
		if err == nil {
			for _, name := range names {
				if name == "" {
					continue
				}
				cmd, _, err := k.GetStringValue(name)
				if err != nil {
					continue
				}
				id := src.idPrefix + ":" + name
				if seen[id] {
					continue
				}
				seen[id] = true
				entries = append(entries, StartupEntry{
					ID:         id,
					Name:       name,
					Command:    cmd,
					Source:     src.label,
					Enabled:    startupApprovedEnabled(approved[name]),
					NeedsAdmin: src.needsAdmin,
					Exe:        expandEnv(parseCommandExe(cmd)),
				})
			}
		}
		k.Close()
	}
	entries = append(entries, listStartupFolder(userStartupDir(), "folder", "Startup folder", false)...)
	entries = append(entries, listStartupFolder(commonStartupDir(), "commonfolder", "Common Startup folder", true)...)
	sort.Slice(entries, func(i, j int) bool {
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return entries
}

func userStartupDir() string {
	if appData := os.Getenv("APPDATA"); appData != "" {
		return filepath.Join(appData, `Microsoft\Windows\Start Menu\Programs\Startup`)
	}
	return ""
}

func commonStartupDir() string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs\Startup`)
	}
	return ""
}

const disabledSubfolder = "Disabled by Background Guard"

func listStartupFolder(dir, idPrefix, label string, needsAdmin bool) []StartupEntry {
	if dir == "" {
		return nil
	}
	var out []StartupEntry
	approved := readApproved(registry.CURRENT_USER, approvedFolderPath)
	scan := func(folder string, enabled bool) {
		files, err := os.ReadDir(folder)
		if err != nil {
			return
		}
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			name := f.Name()
			lower := strings.ToLower(name)
			if lower == "desktop.ini" {
				continue
			}
			if !(strings.HasSuffix(lower, ".lnk") || strings.HasSuffix(lower, ".exe") ||
				strings.HasSuffix(lower, ".bat") || strings.HasSuffix(lower, ".cmd") ||
				strings.HasSuffix(lower, ".url")) {
				continue
			}
			full := filepath.Join(folder, name)
			exe := ""
			if strings.HasSuffix(lower, ".lnk") {
				if data, err := os.ReadFile(full); err == nil {
					exe = lnkTargetHeuristic(data)
				}
			} else if strings.HasSuffix(lower, ".exe") {
				exe = full
			}
			en := enabled
			if enabled {
				en = startupApprovedEnabled(approved[name])
			}
			out = append(out, StartupEntry{
				ID:         idPrefix + ":" + name,
				Name:       strings.TrimSuffix(name, filepath.Ext(name)),
				Command:    full,
				Source:     label,
				Enabled:    en,
				NeedsAdmin: needsAdmin,
				Exe:        exe,
			})
		}
	}
	scan(dir, true)
	scan(filepath.Join(dir, disabledSubfolder), false)
	return out
}

// setStartupEnabled toggles one entry without deleting its command.
// Registry entries use the StartupApproved flag (same as Task Manager);
// folder entries are moved to/from a disabled subfolder.
func setStartupEnabled(id string, enabled bool) (bool, string) {
	prefix, name, found := strings.Cut(id, ":")
	if !found || name == "" {
		return false, "Unknown startup entry"
	}
	switch prefix {
	case "hkcu", "hklm", "hklm32":
		for _, src := range regSources {
			if src.idPrefix != prefix {
				continue
			}
			k, _, err := registry.CreateKey(src.root, src.approved, registry.SET_VALUE)
			if err != nil {
				if src.needsAdmin {
					return false, "Needs administrator rights — run Background Guard as administrator to change this entry"
				}
				return false, fmt.Sprintf("Could not open StartupApproved key: %v", err)
			}
			defer k.Close()
			ft := time.Now().UnixNano()/100 + 116444736000000000 // FILETIME ticks
			if err := k.SetBinaryValue(name, makeStartupApproved(enabled, ft)); err != nil {
				if src.needsAdmin {
					return false, "Needs administrator rights — run Background Guard as administrator to change this entry"
				}
				return false, fmt.Sprintf("Could not update startup entry: %v", err)
			}
			if enabled {
				return true, name + " will start with Windows"
			}
			return true, name + " will not start with Windows"
		}
		return false, "Unknown startup source"
	case "folder", "commonfolder":
		dir := userStartupDir()
		if prefix == "commonfolder" {
			dir = commonStartupDir()
		}
		if dir == "" {
			return false, "Startup folder not found"
		}
		// name is a file name; refuse path traversal from the frontend.
		if strings.ContainsAny(name, `\/`) || name == ".." {
			return false, "Invalid startup entry"
		}
		disabledDir := filepath.Join(dir, disabledSubfolder)
		var from, to string
		if enabled {
			from = filepath.Join(disabledDir, name)
			to = filepath.Join(dir, name)
			// Also clear any StartupApproved disable flag.
			if k, _, err := registry.CreateKey(registry.CURRENT_USER, approvedFolderPath, registry.SET_VALUE); err == nil {
				k.SetBinaryValue(name, makeStartupApproved(true, 0))
				k.Close()
			}
			if _, err := os.Stat(from); err != nil {
				// Already in place; the approved-flag clear above is enough.
				return true, strings.TrimSuffix(name, filepath.Ext(name)) + " will start with Windows"
			}
		} else {
			from = filepath.Join(dir, name)
			to = filepath.Join(disabledDir, name)
			if err := os.MkdirAll(disabledDir, 0o755); err != nil {
				if prefix == "commonfolder" {
					return false, "Needs administrator rights — run Background Guard as administrator to change this entry"
				}
				return false, fmt.Sprintf("Could not create disabled folder: %v", err)
			}
		}
		if err := os.Rename(from, to); err != nil {
			if prefix == "commonfolder" {
				return false, "Needs administrator rights — run Background Guard as administrator to change this entry"
			}
			return false, fmt.Sprintf("Could not move startup item: %v", err)
		}
		display := strings.TrimSuffix(name, filepath.Ext(name))
		if enabled {
			return true, display + " will start with Windows"
		}
		return true, display + " will not start with Windows"
	}
	return false, "Unknown startup entry"
}

// disableStartupForApps matches selected app keys to startup entries and
// disables them, reporting each app (including unmatched ones).
func disableStartupForApps(keys []string, whitelist []string) []CloseResult {
	procs := enumerateProcesses()
	groups := groupProcesses(procs, int(windows.GetCurrentProcessId()), currentSession(), whitelist)
	byKey := map[string]*AppGroup{}
	for i := range groups {
		byKey[groups[i].Key] = &groups[i]
	}
	entries := listStartupEntries()
	results := make([]CloseResult, 0, len(keys))
	for _, key := range keys {
		g, ok := byKey[key]
		if !ok {
			results = append(results, CloseResult{Name: key, OK: false, Msg: "App is not running; open the Startup page to manage its entry"})
			continue
		}
		entry := matchStartup(*g, entries)
		if entry == nil {
			results = append(results, CloseResult{Name: g.Name, OK: false, Msg: "No startup entry found for this app"})
			continue
		}
		if !entry.Enabled {
			results = append(results, CloseResult{Name: g.Name, OK: true, Msg: "Already disabled at startup"})
			continue
		}
		ok2, msg := setStartupEnabled(entry.ID, false)
		results = append(results, CloseResult{Name: g.Name, OK: ok2, Msg: msg})
	}
	return results
}

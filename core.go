package main

import (
	"sort"
	"strings"
)

// ---------- Types shared by backend and frontend ----------

type PIDRef struct {
	PID     int   `json:"pid"`
	Created int64 `json:"created"` // FILETIME ticks; guards against PID reuse
}

type ProcInfo struct {
	PID      int
	PPID     int
	Name     string // exe base name, e.g. "brave.exe"
	Exe      string // full path, may be empty if access denied
	RAM      uint64 // working set bytes
	Created  int64
	Session  uint32
	Windowed bool
}

type AppGroup struct {
	Key      string   `json:"key"`
	Name     string   `json:"name"`
	Desc     string   `json:"desc"`
	RAM      uint64   `json:"ram"`
	Procs    int      `json:"procs"`
	PIDs     []PIDRef `json:"pids"`
	Status   string   `json:"status"` // safe | caution | protected
	Windowed bool     `json:"windowed"`
	Exe      string   `json:"exe"`
	Icon     string   `json:"icon"`
	Reason   string   `json:"reason"`
	Startup  *struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	} `json:"startup"`
	exes []string // all member exe paths (lowercase), for startup matching
}

type StartupEntry struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Command    string `json:"command"`
	Source     string `json:"source"`
	Enabled    bool   `json:"enabled"`
	NeedsAdmin bool   `json:"needsAdmin"`
	Exe        string `json:"exe"`
}

type RecentItem struct {
	Time string `json:"time"`
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Msg  string `json:"msg"`
	RAM  uint64 `json:"ram"`
}

type CustomProfile struct {
	Name string   `json:"name"`
	Keys []string `json:"keys"`
}

type Settings struct {
	AutoRefresh    int             `json:"autoRefresh"` // seconds, 0 = off
	ConfirmClose   bool            `json:"confirmClose"`
	ForceDefault   bool            `json:"forceDefault"`
	ShowWindowed   bool            `json:"showWindowed"`
	Whitelist      []string        `json:"whitelist"`
	CustomProfiles []CustomProfile `json:"customProfiles"`
	Recent         []RecentItem    `json:"recent"`
}

func defaultSettings() Settings {
	return Settings{
		AutoRefresh:    10,
		ConfirmClose:   true,
		ForceDefault:   false,
		ShowWindowed:   true,
		Whitelist:      []string{},
		CustomProfiles: []CustomProfile{},
		Recent:         []RecentItem{},
	}
}

func sanitizeSettings(s Settings) Settings {
	d := defaultSettings()
	switch s.AutoRefresh {
	case 0, 5, 10, 30, 60:
	default:
		s.AutoRefresh = d.AutoRefresh
	}
	if s.Whitelist == nil {
		s.Whitelist = []string{}
	}
	if s.CustomProfiles == nil {
		s.CustomProfiles = []CustomProfile{}
	}
	if s.Recent == nil {
		s.Recent = []RecentItem{}
	}
	if len(s.Recent) > 30 {
		s.Recent = s.Recent[:30]
	}
	if len(s.Whitelist) > 200 {
		s.Whitelist = s.Whitelist[:200]
	}
	if len(s.CustomProfiles) > 20 {
		s.CustomProfiles = s.CustomProfiles[:20]
	}
	return s
}

// ---------- Classification ----------

const (
	StatusSafe      = "safe"
	StatusCaution   = "caution"
	StatusProtected = "protected"
)

// Core Windows/shell processes: never shown, never touched.
var coreExclude = map[string]bool{
	"system": true, "registry": true, "smss.exe": true, "csrss.exe": true,
	"wininit.exe": true, "winlogon.exe": true, "services.exe": true,
	"lsass.exe": true, "svchost.exe": true, "fontdrvhost.exe": true,
	"dwm.exe": true, "explorer.exe": true, "sihost.exe": true,
	"taskhostw.exe": true, "runtimebroker.exe": true, "searchhost.exe": true,
	"searchindexer.exe": true, "startmenuexperiencehost.exe": true,
	"shellexperiencehost.exe": true, "textinputhost.exe": true,
	"ctfmon.exe": true, "conhost.exe": true, "audiodg.exe": true,
	"spoolsv.exe": true, "dashost.exe": true, "wudfhost.exe": true,
	"dllhost.exe": true, "backgroundtaskhost.exe": true,
	"applicationframehost.exe": true, "systemsettings.exe": true,
	"securityhealthservice.exe": true, "msmpeng.exe": true,
	"nissrv.exe": true, "sgrmbroker.exe": true, "wmiprvse.exe": true,
	"trustedinstaller.exe": true, "tiworker.exe": true, "vssvc.exe": true,
	"memory compression": true, "secure system": true, "idle": true,
	"widgets.exe": true, "widgetservice.exe": true, "lockapp.exe": true,
	"logonui.exe": true, "userinit.exe": true, "dwwin.exe": true,
	"werfault.exe": true, "werfaultsecure.exe": true, "csrss": true,
	"fontdrvhost": true, "winresume.exe": true, "bootim.exe": true,
	"crossdeviceservice.exe": true, "phoneexperiencehost.exe": true,
	"defendersessionhelper.exe": true, "smartscreen.exe": true,
	"mpcmdrun.exe": true, "msedgewebview2.exe": true, "sppsvc.exe": true, "searchprotocolhost.exe": true,
	"searchfilterhost.exe": true, "prevhost.exe": true, "splwow64.exe": true,
	"wermgr.exe": true, "lsaiso.exe": true, "ngciso.exe": true,
}

// Always protected: shown locked, never closed by Background Guard.
var protectedPatterns = []string{
	"atrust", "sangfor", "transsioner", "keymagic", "backgroundguard",
}

// Optional helpers that are normally fine to close when unused.
var safePatterns = []string{
	"docker", "agentroom", "idman", "iemonext", "memu", "snippingtool",
	"screenclippinghost", "fxsound", "ldplayer", "dnplayer",
}

// Apps where closing can lose a session, unsaved work, or a connection.
var cautionPatterns = []string{
	// browsers
	"brave", "chrome", "msedge", "firefox", "opera", "arc", "vivaldi", "chromium",
	// VPN / remote
	"x-vpn", "venusvpn", "openvpn", "wireguard", "nordvpn", "expressvpn",
	"surfshark", "protonvpn", "msrdc", "mstsc", "anydesk", "teamviewer",
	// chat / meetings
	"telegram", "whatsapp", "discord", "slack", "teams", "zoom", "wechat",
	"viber", "messenger", "signal", "skype", "feishu", "lark",
	// creative / office / editors
	"photoshop", "illustrator", "premiere", "afterfx", "indesign", "figma",
	"blender", "winword", "excel", "powerpnt", "outlook", "onenote",
	"code", "antigravity", "idea64", "devenv", "studio64", "notepad++",
	// AI / dev tools that may be mid-task
	"chatgpt", "codex", "claude", "deepseek", "node", "python", "java",
	// media / games launchers
	"spotify", "steam", "epicgameslauncher",
}

func baseLower(pathOrName string) string {
	p := strings.ReplaceAll(pathOrName, "/", `\`)
	if i := strings.LastIndex(p, `\`); i >= 0 {
		p = p[i+1:]
	}
	return strings.ToLower(p)
}

func containsAny(s string, patterns []string) (string, bool) {
	for _, p := range patterns {
		if strings.Contains(s, p) {
			return p, true
		}
	}
	return "", false
}

// classify decides the status of one app group. key is the group key,
// name/exe are used for pattern matching. Returns (status, reason, exclude).
func classify(key, name, exe string, whitelist []string) (string, string, bool) {
	base := baseLower(exe)
	if base == "" || base == "." {
		base = strings.ToLower(name)
	}
	if coreExclude[base] {
		return StatusProtected, "Windows system process", true
	}
	for _, w := range whitelist {
		if w == key {
			return StatusProtected, "Protected by your whitelist", false
		}
	}
	hay := strings.ToLower(key + " " + name + " " + base)
	if _, ok := containsAny(hay, protectedPatterns); ok {
		return StatusProtected, "Always protected", false
	}
	if _, ok := containsAny(hay, safePatterns); ok {
		return StatusSafe, "Optional helper — safe to close when unused", false
	}
	if _, ok := containsAny(hay, cautionPatterns); ok {
		return StatusCaution, "May hold a session or unsaved work", false
	}
	// Anything inside the Windows folder that we do not know: hands off
	// unless it is a known safe helper (handled above).
	lowerExe := strings.ToLower(exe)
	if strings.Contains(lowerExe, `\windows\system32\`) ||
		strings.Contains(lowerExe, `\windows\syswow64\`) {
		return StatusProtected, "Windows component", false
	}
	return StatusCaution, "Unknown app — check before closing", false
}

func isAlwaysProtected(key, name, exe string) bool {
	hay := strings.ToLower(key + " " + name + " " + baseLower(exe))
	_, ok := containsAny(hay, protectedPatterns)
	return ok
}

// ---------- Grouping ----------

type knownGroup struct {
	key, name, desc string
	patterns        []string // substrings of exe base name
}

var knownGroups = []knownGroup{
	{"docker", "Docker Desktop", "Containers and backend services",
		[]string{"docker desktop", "com.docker", "docker-agent", "docker.exe", "dockerd"}},
	{"agentroom", "AgentRoom", "AI team workspace",
		[]string{"agentroom"}},
	{"idm", "Internet Download Manager", "Download helper",
		[]string{"idman", "iemonext"}},
	{"memu", "MEmu Service", "Android emulator service",
		[]string{"memu"}},
	{"atrust", "Sangfor aTrust", "Company secure access",
		[]string{"atrust", "sangfor"}},
	{"transsioner", "Transsioner", "Work messaging",
		[]string{"transsioner"}},
	{"keymagic", "KeyMagic", "Myanmar keyboard",
		[]string{"keymagic"}},
	{"brave", "Brave", "Browser background processes",
		[]string{"brave"}},
	{"chrome", "Google Chrome", "Browser background processes",
		[]string{"chrome"}},
	{"edge", "Microsoft Edge", "Browser background processes",
		[]string{"msedge"}},
	{"firefox", "Firefox", "Browser background processes",
		[]string{"firefox"}},
	{"xvpn", "X-VPN", "VPN connection",
		[]string{"x-vpn"}},
	{"venusvpn", "Venus VPN", "VPN connection",
		[]string{"venusvpn"}},
	{"chatgpt", "ChatGPT", "AI assistant",
		[]string{"chatgpt"}},
	{"codex", "Codex", "AI coding agent",
		[]string{"codex"}},
	{"snipping", "Snipping Tool", "Screenshot tool",
		[]string{"snippingtool", "screenclippinghost"}},
	{"fxsound", "FxSound", "Audio enhancement",
		[]string{"fxsound"}},
}

func groupKeyFor(p ProcInfo) (key, name, desc string) {
	base := baseLower(p.Exe)
	if base == "" || base == "." {
		base = strings.ToLower(p.Name)
	}
	for _, g := range knownGroups {
		for _, pat := range g.patterns {
			if strings.Contains(base, pat) {
				return g.key, g.name, g.desc
			}
		}
	}
	if p.Exe != "" {
		key = "exe:" + strings.ToLower(p.Exe)
	} else {
		key = "name:" + base
	}
	name = prettifyName(base)
	desc = "Background app"
	if p.Windowed {
		desc = "App with open window"
	}
	return key, name, desc
}

func prettifyName(base string) string {
	n := strings.TrimSuffix(base, ".exe")
	n = strings.ReplaceAll(n, "_", " ")
	n = strings.ReplaceAll(n, "-", " ")
	if n == "" {
		return "Unknown app"
	}
	// Capitalize first letter of each word, keep the rest as-is.
	words := strings.Fields(n)
	for i, w := range words {
		if len(w) > 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

// groupProcesses folds helper/tab processes into apps. Only processes in
// the user's session are included, except always-protected apps (aTrust
// often runs as a SYSTEM service in session 0) which are shown locked.
func groupProcesses(procs []ProcInfo, ownPID int, session uint32, whitelist []string) []AppGroup {
	groups := map[string]*AppGroup{}
	order := []string{}
	for _, p := range procs {
		if p.PID <= 4 || p.PID == ownPID {
			continue
		}
		base := baseLower(p.Exe)
		if base == "" || base == "." {
			base = strings.ToLower(p.Name)
		}
		if coreExclude[base] {
			continue
		}
		if strings.Contains(base, "backgroundguard") {
			continue // never list ourselves
		}
		key, name, desc := groupKeyFor(p)
		alwaysProt := isAlwaysProtected(key, name, p.Exe)
		if p.Session != session && !alwaysProt {
			continue
		}
		g, ok := groups[key]
		if !ok {
			g = &AppGroup{Key: key, Name: name, Desc: desc, Exe: p.Exe}
			groups[key] = g
			order = append(order, key)
		}
		g.RAM += p.RAM
		g.Procs++
		g.PIDs = append(g.PIDs, PIDRef{PID: p.PID, Created: p.Created})
		if p.Windowed {
			g.Windowed = true
		}
		if g.Exe == "" && p.Exe != "" {
			g.Exe = p.Exe
		}
		if p.Exe != "" {
			g.exes = append(g.exes, strings.ToLower(p.Exe))
		}
	}
	out := make([]AppGroup, 0, len(order))
	for _, k := range order {
		g := groups[k]
		g.Status, g.Reason, _ = classify(g.Key, g.Name, g.Exe, whitelist)
		if g.Procs > 1 && !strings.Contains(g.Desc, "processes") {
			// keep concept descriptions; process count shown in tooltip
		}
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		// Safe first (concept order), then caution, then protected;
		// inside each band, biggest RAM first.
		ra, rb := statusRank(out[i].Status), statusRank(out[j].Status)
		if ra != rb {
			return ra < rb
		}
		return out[i].RAM > out[j].RAM
	})
	return out
}

func statusRank(s string) int {
	switch s {
	case StatusSafe:
		return 0
	case StatusCaution:
		return 1
	default:
		return 2
	}
}

// ---------- Startup helpers ----------

// parseCommandExe extracts the executable path from a Run-key command.
func parseCommandExe(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}
	if cmd[0] == '"' {
		if end := strings.Index(cmd[1:], `"`); end >= 0 {
			return cmd[1 : 1+end]
		}
		return strings.Trim(cmd, `"`)
	}
	lower := strings.ToLower(cmd)
	if i := strings.Index(lower, ".exe"); i >= 0 {
		return cmd[:i+4]
	}
	if i := strings.Index(lower, ".bat"); i >= 0 {
		return cmd[:i+4]
	}
	if i := strings.Index(lower, ".cmd"); i >= 0 {
		return cmd[:i+4]
	}
	if i := strings.IndexAny(cmd, " \t"); i >= 0 {
		return cmd[:i]
	}
	return cmd
}

// StartupApproved blobs: byte 0 is 2 = enabled, 3 = disabled; the rest is
// a FILETIME of when it was disabled. Windows writes 12 bytes.
func startupApprovedEnabled(blob []byte) bool {
	if len(blob) == 0 {
		return true // no entry means enabled
	}
	return blob[0] != 3 && blob[0] != 7
}

func makeStartupApproved(enabled bool, filetime int64) []byte {
	b := make([]byte, 12)
	if enabled {
		b[0] = 2
	} else {
		b[0] = 3
		for i := 0; i < 8; i++ {
			b[4+i] = byte(filetime >> (8 * i))
		}
	}
	return b
}

// matchStartup finds the startup entry belonging to an app group, by exe
// path first, then by exe base name, then by entry name similarity.
func matchStartup(g AppGroup, entries []StartupEntry) *StartupEntry {
	exeSet := map[string]bool{}
	baseSet := map[string]bool{}
	for _, e := range g.exes {
		exeSet[e] = true
		baseSet[baseLower(e)] = true
	}
	if g.Exe != "" {
		exeSet[strings.ToLower(g.Exe)] = true
		baseSet[baseLower(g.Exe)] = true
	}
	for i := range entries {
		if entries[i].Exe != "" && exeSet[strings.ToLower(entries[i].Exe)] {
			return &entries[i]
		}
	}
	for i := range entries {
		if entries[i].Exe != "" && baseSet[baseLower(entries[i].Exe)] {
			return &entries[i]
		}
	}
	nameLower := strings.ToLower(g.Name)
	for i := range entries {
		en := strings.ToLower(entries[i].Name)
		if en != "" && (strings.Contains(en, nameLower) || strings.Contains(nameLower, en)) {
			return &entries[i]
		}
	}
	return nil
}

// lnkTargetHeuristic extracts a likely target .exe path from .lnk bytes
// without COM: shortcuts store the target as UTF-16 text.
func lnkTargetHeuristic(data []byte) string {
	// Decode as UTF-16LE, keeping printable runs.
	var runes []rune
	for i := 0; i+1 < len(data); i += 2 {
		c := uint16(data[i]) | uint16(data[i+1])<<8
		if c >= 32 && c < 0xFFFE {
			runes = append(runes, rune(c))
		} else {
			runes = append(runes, '\n')
		}
	}
	text := string(runes)
	lower := strings.ToLower(text)
	best := ""
	for _, line := range strings.Split(text, "\n") {
		ll := strings.ToLower(line)
		idx := strings.Index(ll, ".exe")
		if idx < 0 {
			continue
		}
		candidate := line[:idx+4]
		// Trim anything before a drive letter or UNC prefix.
		for i := 0; i+2 < len(candidate); i++ {
			if candidate[i+1] == ':' && candidate[i+2] == '\\' {
				candidate = candidate[i:]
				break
			}
		}
		if strings.Contains(candidate, `\`) && len(candidate) > len(best) {
			best = candidate
		}
	}
	_ = lower
	return best
}

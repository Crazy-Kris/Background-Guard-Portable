package main

import (
	"strings"
	"testing"
)

func TestClassifyProtected(t *testing.T) {
	cases := []struct{ key, name, exe string }{
		{"atrust", "Sangfor aTrust", `C:\Program Files (x86)\Sangfor\aTrust\aTrustAgent\aTrustAgent.exe`},
		{"transsioner", "Transsioner", `C:\Users\u\AppData\Local\Transsioner\Transsioner.exe`},
		{"keymagic", "KeyMagic", `C:\Program Files\KeyMagic\KeyMagic.exe`},
		{"exe:c:\\apps\\backgroundguard.exe", "Backgroundguard", `C:\Apps\BackgroundGuard.exe`},
	}
	for _, c := range cases {
		st, _, excl := classify(c.key, c.name, c.exe, nil)
		if st != StatusProtected || excl {
			t.Errorf("%s: got %s excl=%v, want protected shown", c.name, st, excl)
		}
	}
}

func TestClassifySafeCautionUnknown(t *testing.T) {
	if st, _, _ := classify("docker", "Docker Desktop", `C:\Program Files\Docker\Docker Desktop.exe`, nil); st != StatusSafe {
		t.Errorf("docker = %s, want safe", st)
	}
	if st, _, _ := classify("idm", "Internet Download Manager", `C:\Program Files (x86)\Internet Download Manager\IDMan.exe`, nil); st != StatusSafe {
		t.Errorf("idm = %s, want safe", st)
	}
	if st, _, _ := classify("brave", "Brave", `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`, nil); st != StatusCaution {
		t.Errorf("brave = %s, want caution", st)
	}
	if st, _, _ := classify("xvpn", "X-VPN", `C:\Program Files\X-VPN\X-VPN.exe`, nil); st != StatusCaution {
		t.Errorf("x-vpn = %s, want caution", st)
	}
	if st, _, _ := classify("exe:c:\\tools\\mystery.exe", "Mystery", `C:\Tools\mystery.exe`, nil); st != StatusCaution {
		t.Errorf("unknown = %s, want caution (never safe by default)", st)
	}
	if st, _, _ := classify("exe:c:\\windows\\system32\\somenewthing.exe", "Somenewthing", `C:\Windows\System32\somenewthing.exe`, nil); st != StatusProtected {
		t.Errorf("system32 unknown = %s, want protected", st)
	}
}

func TestClassifyWhitelistAndCore(t *testing.T) {
	st, _, _ := classify("docker", "Docker Desktop", `C:\Docker\Docker Desktop.exe`, []string{"docker"})
	if st != StatusProtected {
		t.Errorf("whitelisted docker = %s, want protected", st)
	}
	_, _, excl := classify("exe:x", "Explorer", `C:\Windows\explorer.exe`, nil)
	if !excl {
		t.Error("explorer should be excluded core")
	}
	_, _, excl = classify("exe:x", "Msedgewebview2", `C:\Windows\System32\Microsoft-Edge-WebView\msedgewebview2.exe`, nil)
	if !excl {
		t.Error("webview2 should be excluded core")
	}
}

func TestGrouping(t *testing.T) {
	procs := []ProcInfo{
		{PID: 10, Name: "brave.exe", Exe: `C:\Brave\brave.exe`, RAM: 500, Created: 1, Session: 1, Windowed: true},
		{PID: 11, Name: "brave.exe", Exe: `C:\Brave\brave.exe`, RAM: 300, Created: 2, Session: 1},
		{PID: 12, Name: "Docker Desktop.exe", Exe: `C:\Docker\Docker Desktop.exe`, RAM: 400, Created: 3, Session: 1},
		{PID: 13, Name: "com.docker.backend.exe", Exe: `C:\Docker\resources\com.docker.backend.exe`, RAM: 200, Created: 4, Session: 1},
		{PID: 14, Name: "aTrustAgent.exe", Exe: `C:\Sangfor\aTrust\aTrustAgent.exe`, RAM: 50, Created: 5, Session: 0},
		{PID: 15, Name: "svchost.exe", Exe: `C:\Windows\System32\svchost.exe`, RAM: 999, Created: 6, Session: 0},
		{PID: 16, Name: "otheruser.exe", Exe: `C:\Apps\otheruser.exe`, RAM: 100, Created: 7, Session: 2},
		{PID: 17, Name: "BackgroundGuard.exe", Exe: `C:\Apps\BackgroundGuard.exe`, RAM: 80, Created: 8, Session: 1},
		{PID: 99, Name: "self.exe", Exe: `C:\Apps\self.exe`, RAM: 10, Created: 9, Session: 1},
	}
	groups := groupProcesses(procs, 99, 1, nil)
	byKey := map[string]AppGroup{}
	for _, g := range groups {
		byKey[g.Key] = g
	}
	if g := byKey["brave"]; g.Procs != 2 || g.RAM != 800 || !g.Windowed || g.Status != StatusCaution {
		t.Errorf("brave group wrong: %+v", g)
	}
	if g := byKey["docker"]; g.Procs != 2 || g.RAM != 600 || g.Status != StatusSafe {
		t.Errorf("docker group wrong: %+v", g)
	}
	if g, ok := byKey["atrust"]; !ok || g.Status != StatusProtected {
		t.Errorf("aTrust (session 0) must be shown protected: %+v ok=%v", g, ok)
	}
	if len(groups) != 3 {
		t.Errorf("expected 3 groups (brave/docker/atrust), got %d: %+v", len(groups), groups)
	}
	// Order: safe, caution, protected.
	if groups[0].Key != "docker" || groups[1].Key != "brave" || groups[2].Key != "atrust" {
		t.Errorf("unexpected order: %s %s %s", groups[0].Key, groups[1].Key, groups[2].Key)
	}
}

func TestParseCommandExe(t *testing.T) {
	cases := map[string]string{
		`"C:\Program Files\Docker\Docker Desktop.exe" -Autostart`: `C:\Program Files\Docker\Docker Desktop.exe`,
		`C:\Apps\KeyMagic.exe /tray`:                              `C:\Apps\KeyMagic.exe`,
		`C:\Program Files\Some App\app.exe --flag`:                `C:\Program Files\Some App\app.exe`,
		`%APPDATA%\Thing\thing.exe`:                               `%APPDATA%\Thing\thing.exe`,
		``:                                                        ``,
	}
	for in, want := range cases {
		if got := parseCommandExe(in); got != want {
			t.Errorf("parseCommandExe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStartupApproved(t *testing.T) {
	if !startupApprovedEnabled(nil) {
		t.Error("missing blob = enabled")
	}
	if !startupApprovedEnabled(makeStartupApproved(true, 0)) {
		t.Error("enabled blob parsed disabled")
	}
	blob := makeStartupApproved(false, 133000000000000000)
	if startupApprovedEnabled(blob) {
		t.Error("disabled blob parsed enabled")
	}
	if len(blob) != 12 || blob[0] != 3 {
		t.Errorf("disabled blob shape wrong: %v", blob)
	}
}

func TestMatchStartup(t *testing.T) {
	g := AppGroup{Key: "docker", Name: "Docker Desktop", Exe: `C:\Program Files\Docker\Docker Desktop.exe`,
		exes: []string{`c:\program files\docker\docker desktop.exe`}}
	entries := []StartupEntry{
		{ID: "hkcu:Docker Desktop", Name: "Docker Desktop", Exe: `C:\Program Files\Docker\Docker Desktop.exe`, Enabled: true},
		{ID: "hkcu:Other", Name: "Other", Exe: `C:\Other\other.exe`, Enabled: true},
	}
	if e := matchStartup(g, entries); e == nil || e.ID != "hkcu:Docker Desktop" {
		t.Errorf("match by exe failed: %+v", e)
	}
	g2 := AppGroup{Key: "keymagic", Name: "KeyMagic", Exe: `C:\KeyMagic\KeyMagic.exe`}
	entries2 := []StartupEntry{{ID: "folder:KeyMagic.lnk", Name: "KeyMagic", Exe: "", Enabled: true}}
	if e := matchStartup(g2, entries2); e == nil {
		t.Error("match by name failed")
	}
	if e := matchStartup(g2, entries); e != nil {
		t.Errorf("false match: %+v", e)
	}
}

func TestSettingsSanitize(t *testing.T) {
	s := sanitizeSettings(Settings{AutoRefresh: 999})
	if s.AutoRefresh != 10 {
		t.Errorf("bad interval not reset: %d", s.AutoRefresh)
	}
	if s.Whitelist == nil || s.Recent == nil || s.CustomProfiles == nil {
		t.Error("nil slices must become empty")
	}
	d := defaultSettings()
	if !d.ConfirmClose || d.ForceDefault || !d.ShowWindowed {
		t.Error("defaults changed unexpectedly")
	}
}

func TestLnkHeuristic(t *testing.T) {
	target := `C:\Program Files\KeyMagic\KeyMagic.exe`
	var data []byte
	data = append(data, []byte{0x4c, 0x00, 0x00, 0x00}...)
	for _, r := range "noise" + target + " /tray" {
		data = append(data, byte(r), 0)
	}
	got := lnkTargetHeuristic(data)
	if !strings.HasSuffix(got, `KeyMagic\KeyMagic.exe`) {
		t.Errorf("lnk heuristic = %q", got)
	}
}

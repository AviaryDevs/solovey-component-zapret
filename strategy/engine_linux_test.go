package strategy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MalenkiySolovey/solovey-host/network/intent"
	"golang.org/x/sys/unix"
)

func TestPinnedEngineValidatesProfiles(t *testing.T) {
	root := os.Getenv("SOLOVEY_TEST_ENGINE_ROOT")
	if root == "" {
		t.Skip("requires independently built nfqws2 engine input")
	}
	value := fixture(t)
	value.Profiles[0].Lists = &NativeLists{
		HostListExclude: []string{"plain.example.test"}, IPSet: []string{"192.0.2.0/24", "2001:db8::/32"},
	}
	value.Profiles = append(value.Profiles, Profile{ID: "udp-quic", Protocol: intent.PacketProtocolUDP, Ports: []uint16{8443},
		Payload: QUICInitial, QUICRepeats: 1})
	cat := namedCatalog(t)
	cat.BlobAssets = map[string]string{"fixture": "40534f4c4f564559"}
	value.Profiles[len(value.Profiles)-1].QUICBlobRef = "fixture"
	sealed, err := cat.SealDraft(Draft{ID: value.ID, Name: "engine argv", Profiles: value.Profiles,
		ListRefs: ListRefs{value.Profiles[0].ID: {HostList: "names", IPSetExclude: "ips"}}})
	if err != nil {
		t.Fatal(err)
	}
	bindings := make([]MarkedStrategy, 6)
	for i := range bindings {
		bindings[i] = MarkedStrategy{Strategy: sealed.Definition, QueueMark: 0x120000 + uint32(i)}
	}
	argv, err := CompileBindings(root, 401, 0x40000000, bindings)
	if err != nil {
		t.Fatal(err)
	}
	validateEngineArgs(t, root, argv)
	value, err = ParseNative("fixture-circular", circularFixture)
	if err != nil {
		t.Fatal(err)
	}
	bindings[0].Strategy = value
	value, err = ParseNative("fixture-http", nativeHTTPFixture)
	if err != nil {
		t.Fatal(err)
	}
	bindings[1].Strategy = value
	value, err = ParseNative("fixture-ranged", rangedProfileFixture())
	if err != nil {
		t.Fatal(err)
	}
	bindings[2].Strategy = value
	value, err = ParseNative("fixture-action-range", rangedActionFixture)
	if err != nil {
		t.Fatal(err)
	}
	bindings[3].Strategy = value
	argv, _, err = CompileBindingsForReturnPath(root, 401, 0x40000000, bindings, true)
	if err != nil {
		t.Fatal(err)
	}
	validateEngineArgs(t, root, argv)
	for _, template := range PresetTemplates() {
		if template.Compatibility != "adapted" {
			continue
		}
		t.Run(template.ID, func(t *testing.T) {
			validatePresetEngine(t, root, PresetInput{Format: "template", TemplateID: template.ID})
		})
	}
	t.Run("managed-package", func(t *testing.T) {
		validatePresetEngine(t, root, PresetInput{Format: "zip", Content: fixturePresetPackage(t, portablePreset)})
	})
	t.Run("managed-binary-package", func(t *testing.T) {
		validatePresetEngine(t, root, PresetInput{Format: "zip", Content: presetBinaryFixture(t, "\xff\x00\x7f"),
			DependencyIDs: []PresetDependencyID{{"blobs/fixture.bin", "portable-blob"}}})
	})
	t.Run("multiple-managed-blobs", func(t *testing.T) {
		catalog, draft := namedBlobBudgetFixture(9, 140)
		record, err := catalog.SealDraft(draft)
		if err != nil {
			t.Fatal(err)
		}
		argv, err := record.Definition.Compile(root, 401, 0x120000, 0x40000000)
		if err != nil {
			t.Fatal(err)
		}
		validateEngineArgs(t, root, argv)
	})
	t.Run("managed-inline-blob-engine-limit", func(t *testing.T) {
		const inlineLimit = 16 << 10
		catalog, draft := namedBlobBudgetFixture(1, inlineLimit)
		record, err := catalog.SealDraft(draft)
		if err != nil {
			t.Fatal(err)
		}
		argv, err := record.Definition.Compile(root, 401, 0x120000, 0x40000000)
		if err != nil {
			t.Fatal(err)
		}
		output := validateEngineArgs(t, root, append([]string{"--debug"}, argv...))
		if !strings.Contains(output, "read 16384 bytes from hex string") {
			t.Fatalf("expected the pinned engine to load the complete inline blob:\n%s", output)
		}
	})
	t.Run("zapretgui-package", func(t *testing.T) {
		validatePresetEngine(t, root, PresetInput{Format: "zip", Content: guiPackageFixture(t, guiFixturePreset, "standalone", nil)})
	})
	t.Run("native-list-byte-budget", func(t *testing.T) {
		text := "--filter-tcp=443 --hostlist-domains=" + strings.Join(namedListFixture(80), ",")
		validatePresetEngine(t, root, PresetInput{Format: "native", Content: []byte(text)})
	})
	t.Run("native-dual-transport", func(t *testing.T) {
		validatePresetEngine(t, root, PresetInput{Format: "native", Content: []byte(dualTransportFixture)})
	})
	t.Run("native-compact-port-ranges", func(t *testing.T) {
		text := "--filter-tcp=80,40000-46000,65534-65535 --filter-udp=3478-19302"
		validatePresetEngine(t, root, PresetInput{Format: "native", Content: []byte(text)})
	})
	t.Run("native-wildcard-and-negated-ports", func(t *testing.T) {
		text := "--filter-tcp=~80-82,81 --filter-udp=*"
		validateEngineArgs(t, root, []string{"--qnum=401", "--filter-tcp=~80-82,81", "--filter-udp=*"})
		validatePresetEngine(t, root, PresetInput{Format: "native", Content: []byte(text)})
	})
	t.Run("native-profile-template", func(t *testing.T) {
		validateEngineArgs(t, root, append([]string{"--qnum=401", "--lua-init=@" + filepath.Join(root, "lua", "zapret-lib.lua"),
			"--lua-init=@" + filepath.Join(root, "lua", "zapret-antidpi.lua")}, strings.Fields(nativeTemplateFixture)...))
		validatePresetEngine(t, root, PresetInput{Format: "native", Content: []byte(nativeTemplateFixture)})
	})
	t.Run("composed-native-templates", func(t *testing.T) {
		native := append([]string{"--debug", "--qnum=401", "--lua-init=@" + filepath.Join(root, "lua", "zapret-lib.lua"),
			"--lua-init=@" + filepath.Join(root, "lua", "zapret-antidpi.lua")}, strings.Fields(composedHTTPTemplates)...)
		value, err := ParseNative("template-order", composedHTTPTemplates)
		if err != nil {
			t.Fatal(err)
		}
		compiled, err := value.Compile(root, 401, 0x120000, 0x40000000)
		if err != nil {
			t.Fatal(err)
		}
		actions := func(output string) string {
			var snapshots []string
			for line := range strings.SplitSeq(output, "\n") {
				if !strings.HasPrefix(line, "profile ") {
					continue
				}
				if _, snapshot, found := strings.Cut(line, " lua "); found {
					snapshots = append(snapshots, snapshot)
				}
			}
			return strings.Join(snapshots, "\n")
		}
		want := actions(validateEngineArgs(t, root, native))
		got := actions(validateEngineArgs(t, root, append([]string{"--debug"}, compiled...)))
		if !strings.Contains(want, "http_domcase(") || !strings.Contains(want, "http_hostcase(") || got != want {
			t.Fatalf("pinned engine action order or payload/range snapshots differ\nactual: %s\nexpected: %s", got, want)
		}
	})
	t.Run("native-tcp-window", func(t *testing.T) {
		validatePresetEngine(t, root, PresetInput{Format: "native", Content: []byte(nativeTCPWindowFixture)})
	})
	t.Run("native-skipped-profile", func(t *testing.T) {
		validateEngineArgs(t, root, append([]string{"--qnum=401", "--lua-init=@" + filepath.Join(root, "lua", "zapret-lib.lua"),
			"--lua-init=@" + filepath.Join(root, "lua", "zapret-antidpi.lua")}, strings.Fields(nativeSkippedFixture)...))
		validatePresetEngine(t, root, PresetInput{Format: "native", Content: []byte(nativeSkippedFixture)})
	})
	t.Run("native-passive-and-pass", func(t *testing.T) {
		validatePresetEngine(t, root, PresetInput{Format: "native", Content: []byte(nativePassiveFixture)})
	})
}

func validatePresetEngine(t *testing.T, root string, input PresetInput) {
	t.Helper()
	_, review, err := emptyPresetCatalog().PreparePreset("engine-preset", input)
	if err != nil || review.Record == nil {
		t.Fatalf("preset admission: %v, %+v", err, review.Issues)
	}
	bindings := []MarkedStrategy{{Strategy: review.Record.Definition, QueueMark: 0x120000}}
	var argv []string
	if review.Record.Definition.NeedsReturn {
		argv, _, err = CompileBindingsForReturnPath(root, 401, 0x40000000, bindings, false)
	} else {
		argv, err = CompileBindings(root, 401, 0x40000000, bindings)
	}
	if err != nil {
		t.Fatal(err)
	}
	validateEngineArgs(t, root, argv)
}

func TestPinnedEngineRunsManagedLua(t *testing.T) {
	root := os.Getenv("SOLOVEY_TEST_ENGINE_ROOT")
	if root == "" {
		t.Skip("requires independently built nfqws2 engine input")
	}
	dependency := "\xef\xbb\xbf#!/usr/bin/env lua\r\nreturn { verdict = function() return VERDICT_PASS end, edit = function() return VERDICT_MODIFY | VERDICT_PRESERVE_NEXT end }"
	source := `
local dep = require("example")
assert(_G == _ENV and getmetatable(_G) == false)
assert(io == nil and load == nil and loadfile == nil and dofile == nil and package == nil and debug == nil)
assert(os.execute == nil and os.getenv == nil and os.remove == nil)
assert(stat == nil and conntrack_feed == nil)
assert(type(rawsend) == "function" and type(rawsend_dissect) == "function")
assert(not pcall(rawsend, "fixture") and not pcall(rawsend_dissect, {}))
assert(type(reconstruct_dissect) == "function" and type(csum_tcp_fix) == "function")
assert(#timer_enum() == 0 and timer_info("trusted_fixture") == nil)
local function tick() end
function timer_callback() end
assert(timer_set("tick", "timer_callback", 60000, true) == nil)
local info = timer_info("tick")
assert(info.name == "tick" and info.func == timer_callback and info.oneshot)
assert(#timer_enum() == 1 and timer_enum()[1] == "tick")
assert(timer_set("tick", tick, 60000, false) == nil)
assert(timer_info("tick").func == tick and not timer_info("tick").oneshot)
local fired = false
local function notify(name, data)
    assert(name == "notify" and data == "managed data")
    fired = true
end
timer_set("notify", notify, 10, true, "managed data")
function check_timer()
    assert(fired)
    return VERDICT_PASS
end
assert(type(get_source_ip) == "function" and type(get_ifaddrs) == "function")
local address = pton("192.0.2.1")
assert(type(address) == "string" and ntop(address) == "192.0.2.1")
assert(bitand(7, 3) == 3 and bitor(4, 1) == 5 and u16(bu16(80)) == 80)
assert(type(TH_SYN) == "number" and type(TCP_KIND_SCALE) == "number" and type(b_debug) == "boolean")
assert(find_tcp_option({{kind = TCP_KIND_SCALE, data = bu8(7)}}, TCP_KIND_SCALE) == 1)
assert(type(get_ifaddrs()) == "table")
assert(DLOG_ERR("managed native API probe") == nil)
assert(getmetatable("") == nil)
assert(not pcall(require, "unselected"))
function observe(ctx, desync)
    assert(desync.track.private == nil)
    assert(desync.track.lua_state.private == nil)
    assert(direction_check(desync) and not direction_check(desync, "in"))
    direction_cutoff_opposite(ctx, desync)
    local cutoff = desync.track.lua_state.cutoff_shim[desync.func_instance]
    assert(cutoff[false] and not cutoff[true])
    instance_cutoff_shim(ctx, desync, true)
    assert(cutoff[true])
    desync.track.seen = true
    desync.track.lua_state.seen = true
    assert(u16(bu16(80)) == 80)
    local wire = reconstruct_dissect(desync.dis)
    assert(rawsend(wire, {fwmark = desync.fwmark, ifout = desync.ifout, repeats = 2}))
    assert(rawsend_dissect(desync.dis))
    assert(not pcall(rawsend, wire, {ifout = "unselected"}))
    assert(not pcall(rawsend, wire, {fwmark = desync.fwmark + 1}))
    desync.dis.udp.uh_dport = desync.dis.udp.uh_dport + 1
    assert(not pcall(rawsend_dissect, desync.dis))
    return dep.verdict()
end
local retained
function edit(ctx, desync)
    assert(desync.track.lua_state.seen)
    retained = desync.dis
    retained.payload = "new"
    return dep.edit()
end
function invalid(ctx, desync)
    retained.payload = "not shared"
    desync.dis.ip.ip_dst = "bad address"
    return VERDICT_MODIFY
end
function retarget(ctx, desync)
    desync.dis.udp.uh_dport = desync.dis.udp.uh_dport + 1
    return VERDICT_MODIFY
end
function multiple() return VERDICT_PASS, VERDICT_DROP end
function invalid_flag() return VERDICT_MODIFY | 8 end
function error_action() error("controlled action failure") end
assert(type(rawsend_payload_segmented) == "function")
assert(not pcall(rawsend_payload_segmented, {}, "outside", 0))
assert(blob({}, "0x6162") == "ab")
assert(blob_or_def({}, nil, "default") == "default")
assert(blob({reasm_data = "owned"}, "reasm_data") == "owned")
assert(not blob_exist({}, "trusted_fixture_blob"))
assert(not pcall(blob, {}, "trusted_fixture_blob"))
assert(not pcall(tls_mod_shim, {}, "", "sni=%trusted_fixture_blob", ""))
function adjust_ttl(dis)
    dis.ip.ip_ttl = 42
end
function segmented(ctx, desync)
    local raw = {fwmark = desync.fwmark, ifout = desync.ifout, repeats = 2}
    local opts = {rawsend = raw, fooling = {fool = "adjust_ttl"}}
    local ok, result = pcall(rawsend_payload_segmented, desync, "0123456789", 2, opts)
    if not ok then DLOG_ERR(tostring(result)) end
    assert(ok and result)
    assert(not pcall(rawsend_payload_segmented, desync, "blocked", 0,
        {rawsend = {fwmark = desync.fwmark + 1}}))
    assert(not pcall(rawsend_payload_segmented, desync, "blocked", 0,
        {rawsend = {ifout = "unselected"}}))
    assert(not pcall(rawsend_payload_segmented, desync, "blocked", 0,
        {fooling = {fool = "trusted_only"}}))
    desync.dis.tcp.th_dport = desync.dis.tcp.th_dport + 1
    assert(not pcall(rawsend_payload_segmented, desync, "blocked", 0, opts))
    return VERDICT_PASS
end`
	modules := []LuaModule{
		{"example", LuaDraft{Origin: "external", SourceRef: "test fixture", Source: dependency}, LuaSourceDigest(dependency), LuaSourceDigest(dependency)},
		{"operator", LuaDraft{Origin: "administrator", Source: source}, LuaSourceDigest(source), ""},
	}
	program, entries, err := CompileManagedLua(0, modules, []string{"observe", "edit", "invalid", "retarget", "multiple", "invalid_flag", "error_action", "check_timer", "segmented"})
	if err != nil {
		t.Fatal(err)
	}
	otherSource := `
assert(#timer_enum() == 0 and timer_info("tick") == nil)
assert(not timer_del("tick"))
function observe() return VERDICT_PASS end
assert(timer_set("tick", "observe", 60000, true) == nil)
assert(timer_info("tick").func == observe)
assert(timer_del("tick") and #timer_enum() == 0)`
	other, _, err := CompileManagedLua(1, []LuaModule{{
		ID: "operator", Draft: LuaDraft{Origin: "administrator", Source: otherSource}, Digest: LuaSourceDigest(otherSource),
	}}, []string{"observe"})
	if err != nil {
		t.Fatal(err)
	}
	// Run the pinned Lua engine with inert packets and a send stub. Exercise
	// normal native timers and check the wrapper before it reaches the socket.
	program = `
local sent = 0
local tcp_segments = {}
local relied_on_trusted_global = false
trusted_fixture_blob = "separate engine resource"
function trusted_only() relied_on_trusted_global = true end
rawsend = function(wire, options)
    sent = sent + 1
    assert(options == nil or options.repeats == 2)
    local dis = dissect(wire)
    if dis.tcp then
        assert(options.fwmark == 17 and options.ifout == "lo")
        assert(dis.ip.ip_ttl == 42 and dis.tcp.th_dport == 443)
        tcp_segments[#tcp_segments + 1] = {payload = dis.payload, seq = dis.tcp.th_seq}
    end
    return true
end
timer_set("trusted_fixture", function() end, 60000, true)
` + program + "do\n" + other + "end\n" + `
local original = dissect(parse_hex("4500001f00000000401100007f0000017f000001c001a157000b00006f6c64"))
assert(original.udp and original.payload == "old")
local packet = {dis = original, fwmark = 17, ifout = "lo", arg = {}, outgoing = true, func_instance = "fixture",
    track = {private = function() end, lua_state = {private = true}}}
assert(solovey_managed_0_0(nil, packet) == VERDICT_PASS)
assert(sent == 2 and timer_info("trusted_fixture").oneshot)
assert(packet.track.seen == nil and packet.track.lua_state.seen == nil)
assert(packet.track.lua_state.cutoff_shim == nil)
assert(solovey_managed_0_1(nil, packet) == (VERDICT_MODIFY | VERDICT_PRESERVE_NEXT))
assert(original.payload == "old" and packet.dis.payload == "new")
assert(dissect(reconstruct_dissect(packet.dis)).payload == "new")
local committed = packet.dis
for index = 2, 6 do
    assert(_G["solovey_managed_0_" .. index](nil, packet) == VERDICT_DROP)
    assert(packet.dis == committed and packet.dis.payload == "new")
end
assert(not pcall(solovey_bind, "invalidtest", "missing_function"))
local tcp = dissect(parse_hex("4500002800000000400600007f0000017f000001c00101bb00000064000000005010010000000000"))
assert(tcp.tcp.th_dport == 443 and tcp.tcp.th_seq == 100)
local tcp_packet = {dis = tcp, fwmark = 17, ifout = "lo", arg = {}, tcp_mss = 4}
assert(solovey_managed_0_8(nil, tcp_packet) == VERDICT_PASS)
assert(sent == 5 and #tcp_segments == 3 and not relied_on_trusted_global)
assert(tcp_segments[1].payload == "0123" and tcp_segments[1].seq == 102)
assert(tcp_segments[2].payload == "4567" and tcp_segments[2].seq == 106)
assert(tcp_segments[3].payload == "89" and tcp_segments[3].seq == 110)
assert(tcp_packet.dis.tcp.th_dport == 443)
timer_set("verify_fixture", function()
    assert(solovey_managed_0_7(nil, packet) == VERDICT_PASS)
    print("MANAGED_LUA_CALLBACKS_VERIFIED")
    os.exit(0)
end, 100, true)
`
	trustedLibrary, err := os.ReadFile(filepath.Join(root, "lua", "zapret-lib.lua"))
	if err != nil {
		t.Fatal(err)
	}
	library := sealedEngineLua(t, string(trustedLibrary))
	file := sealedEngineLua(t, program)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(root, "nfqws2"), "--intercept=0", "--uid=65534:65534",
		"--lua-init=@/proc/self/fd/3", "--lua-init=@/proc/self/fd/4",
		"--filter-tcp=443", "--lua-desync="+entries[0])
	cmd.Dir = root
	cmd.ExtraFiles = []*os.File{library, file}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "MANAGED_LUA_CALLBACKS_VERIFIED") || !strings.Contains(string(out), "managed Lua action failed") {
		t.Fatalf("nfqws2 managed source: %v\n%s", err, out)
	}
}

func TestPinnedEngineAppliesManagedLuaVerdicts(t *testing.T) {
	root, parent := os.Getenv("SOLOVEY_TEST_ENGINE_ROOT"), os.Getenv("SOLOVEY_TEST_PARENT_NETNS")
	if root == "" || parent == "" {
		t.Skip("requires the pinned engine and a disposable network namespace")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	initNS, initErr := os.Readlink("/proc/1/ns/net")
	links, linkErr := net.Interfaces()
	if err != nil || initErr != nil || current == parent || current == initNS || linkErr != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("refusing to install a managed Lua test queue outside a disposable loopback-only namespace")
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addr := listener.LocalAddr().(*net.UDPAddr)
	const source = `function edit(ctx, desync)
    if not desync.outgoing then return end
    if desync.dis.payload == "reject" then
        desync.dis.udp.uh_dport = desync.dis.udp.uh_dport + 1
    else
        desync.dis.payload = desync.dis.payload:upper()
    end
    return VERDICT_MODIFY
end`
	lua := LuaDraft{Origin: "administrator", Source: source}
	native := fmt.Sprintf("--filter-udp=%d --payload=all --lua-desync=edit", addr.Port)
	catalog := Catalog{Schema: CatalogSchema, Records: map[string]Record{}, LuaDrafts: map[string]LuaDraft{"operator": lua}}
	refs := []LuaReference{{ID: "operator", Revision: lua.Revision()}}
	record, err := catalog.SealDraft(Draft{ID: "managed-edit", Name: "Managed edit", Raw: &native, ManagedLua: refs})
	if err != nil {
		t.Fatal(err)
	}
	modules, err := catalog.SelectedLua(refs)
	if err != nil {
		t.Fatal(err)
	}
	const queue, mark, loop = 323, 0x120000, 0x40000000
	args, _, program, err := CompileManagedBindings(root, "/proc/self/fd/3", queue, loop, []MarkedStrategy{{Strategy: record.Definition, QueueMark: mark}},
		[][]LuaModule{modules}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	engine := exec.CommandContext(t.Context(), filepath.Join(root, "nfqws2"), append([]string{"--uid=65534:65534"}, args...)...)
	engine.Dir, engine.Stdout, engine.Stderr = root, &output, &output
	engine.ExtraFiles = []*os.File{sealedEngineLua(t, program)}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = engine.Process.Kill()
		_ = engine.Wait()
		if t.Failed() {
			t.Log(output.String())
		}
	})
	waitForQueueCondition(t, func() bool { _, bound := queueDrops(t, queue); return bound })
	nft := exec.CommandContext(t.Context(), "nft", "-f", "-")
	nft.Stdin = strings.NewReader(fmt.Sprintf(`add table inet zapret_managed_fixture
add chain inet zapret_managed_fixture output { type filter hook output priority 0; policy accept; }
add rule inet zapret_managed_fixture output oifname "lo" ip daddr 127.0.0.1 udp dport %d queue num %d
`, addr.Port, queue))
	if out, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("install isolated fixture queue: %v\n%s", err, out)
	}
	for _, tc := range []struct {
		mark       int
		send, want string
	}{{0, "unchanged", "unchanged"}, {mark, "edit", "EDIT"}, {mark, "reject", ""}, {mark, "recover", "RECOVER"}} {
		client, err := net.DialUDP("udp4", nil, addr)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		raw, err := client.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var markErr error
		if err := raw.Control(func(fd uintptr) {
			markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, tc.mark)
		}); err != nil || markErr != nil {
			t.Fatalf("fixture mark: %v; %v", err, markErr)
		}
		if _, err := client.Write([]byte(tc.send)); err != nil {
			t.Fatal(err)
		}
		_ = listener.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var received [32]byte
		n, from, err := listener.ReadFromUDP(received[:])
		if tc.want == "" {
			if !os.IsTimeout(err) {
				t.Fatalf("rejected edit reached peer: %q, %v", received[:n], err)
			}
			continue
		}
		if err != nil || string(received[:n]) != tc.want || from.Port != client.LocalAddr().(*net.UDPAddr).Port {
			t.Fatalf("receiving %q from admitted flow: got %q from %v, %v", tc.want, received[:n], from, err)
		}
	}
	if _, bound := queueDrops(t, queue); !bound {
		t.Fatal("the managed runtime lost its queue")
	}
	t.Log("native managed packet edit, unselected path, rejection and recovery verified")
}

func sealedEngineLua(t *testing.T, program string) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate("solovey-test-zapret-lua", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "solovey-test-zapret-lua")
	t.Cleanup(func() { _ = file.Close() })
	if _, err := file.WriteString(program); err != nil {
		t.Fatal(err)
	}
	if err := file.Chmod(0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestPinnedEngineRunsManagedCircular(t *testing.T) {
	root, parent := os.Getenv("SOLOVEY_TEST_ENGINE_ROOT"), os.Getenv("SOLOVEY_TEST_PARENT_NETNS")
	if root == "" || parent == "" {
		t.Skip("requires the pinned engine and a disposable network namespace")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	initNS, initErr := os.Readlink("/proc/1/ns/net")
	links, linkErr := net.Interfaces()
	if err != nil || initErr != nil || current == parent || current == initNS || linkErr != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("refusing to install a Circular test queue outside a disposable loopback-only namespace")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addr := listener.Addr().(*net.TCPAddr)
	const source = `function inspect(ctx, pkt)
    assert(pkt.outgoing and pkt.track.lua_state)
    if pkt.arg.phase == "before" then
        assert(ctx ~= nil)
        pkt.track.lua_state.observed = true
        DLOG_ERR("fixture prelude")
    else
        assert(ctx == nil and pkt.track.lua_state.observed)
        DLOG_ERR("fixture variant " .. pkt.arg.strategy)
    end
    return VERDICT_PASS
end`
	lua := LuaDraft{Origin: "administrator", Source: source}
	raw := strings.Replace(managedCircularFixture, "--filter-tcp=443", fmt.Sprintf("--filter-tcp=%d", addr.Port), 1)
	catalog := Catalog{LuaDrafts: map[string]LuaDraft{"operator": lua}}
	refs := []LuaReference{{ID: "operator", Revision: lua.Revision()}}
	record, err := catalog.SealDraft(Draft{ID: "circular-runtime", Name: "Managed Circular", Raw: &raw, ManagedLua: refs})
	if err != nil {
		t.Fatal(err)
	}
	modules, err := catalog.SelectedLua(refs)
	if err != nil {
		t.Fatal(err)
	}
	const queue, mark, loop = 324, 0x120000, 0x40000000
	material, err := CompileInstalledBindings(root, "/not-used-by-this-profile", "/proc/self/fd/3", queue, loop,
		[]MarkedStrategy{{Strategy: record.Definition, QueueMark: mark}}, [][]LuaModule{modules}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	engine := exec.CommandContext(t.Context(), filepath.Join(root, "nfqws2"), append([]string{"--uid=65534:65534"}, material.Args...)...)
	engine.Dir, engine.Stdout, engine.Stderr = root, &output, &output
	engine.ExtraFiles = []*os.File{sealedEngineLua(t, material.Lua)}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = engine.Process.Kill()
		_ = engine.Wait()
		if t.Failed() {
			t.Log(output.String())
		}
	}()
	waitForQueueCondition(t, func() bool { _, bound := queueDrops(t, queue); return bound })
	nft := exec.CommandContext(t.Context(), "nft", "-f", "-")
	nft.Stdin = strings.NewReader(fmt.Sprintf(`add table inet zapret_circular_fixture
add chain inet zapret_circular_fixture output { type filter hook output priority 0; policy accept; }
add rule inet zapret_circular_fixture output oifname "lo" tcp dport %d meta mark 0x%x ct mark set 0x%x queue num %d
add rule inet zapret_circular_fixture output oifname "lo" tcp sport %d ct mark 0x%x meta mark set 0x%x queue num %d
`, addr.Port, mark, mark, queue, addr.Port, mark, mark, queue))
	if out, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("install isolated TCP fixture queue: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "zapret_circular_fixture").Run() })
	const request = "GET / HTTP/1.1\r\nHost: circular.fixture.test\r\nConnection: close\r\n\r\n"
	for _, socketMark := range []int{0, mark} {
		dial := net.Dialer{Timeout: 3 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
			var setErr error
			if err := raw.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, socketMark) }); err != nil {
				return err
			}
			return setErr
		}}
		client, err := dial.Dial("tcp4", addr.String())
		if err != nil {
			t.Fatalf("dial mark %x: %v", socketMark, err)
		}
		defer client.Close()
		_ = client.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(client, request); err != nil {
			t.Fatal(err)
		}
		_ = listener.SetDeadline(time.Now().Add(3 * time.Second))
		server, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
		body := make([]byte, len(request))
		if _, err := io.ReadFull(server, body); err != nil || string(body) != request {
			t.Fatalf("mark %x changed the HTTP request: %q, %v", socketMark, body, err)
		}
	}
	_ = engine.Process.Kill()
	_ = engine.Wait()
	log := output.String()
	if strings.Count(log, "fixture prelude") != 1 || strings.Count(log, "fixture variant 1") != 1 ||
		strings.Index(log, "fixture prelude") >= strings.Index(log, "fixture variant 1") ||
		strings.Contains(log, "fixture variant 2") || strings.Contains(log, "managed Lua action failed") {
		t.Fatal("expected one outgoing prelude followed by one selected variant, and no callback on control or return traffic")
	}
	t.Log("native Circular ran the selected managed callback after its prelude; both peer requests were intact")
}

func validateEngineArgs(t *testing.T, root string, argv []string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(root, "nfqws2"), append([]string{"--dry-run", "--intercept=0"}, argv...)...)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "command line parameters verified") {
		t.Fatalf("nfqws2 dry-run: %v\n%s", err, out)
	}
	t.Logf("nfqws2 dry-run:\n%s", out)
	return string(out)
}

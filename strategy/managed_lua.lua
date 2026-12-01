-- Each selected strategy has its own Lua environment. Native actions continue
-- to use the engine environment and its packet path.
local engine = _G
local base = {}
for _, name in ipairs({
    "assert", "error", "ipairs", "next", "pairs", "pcall", "rawequal", "rawget",
    "rawlen", "rawset", "select", "setmetatable", "tonumber", "tostring", "type", "xpcall",
    "VERDICT_PASS", "VERDICT_MODIFY", "VERDICT_DROP", "VERDICT_MASK", "VERDICT_PRESERVE_NEXT",
    "TH_SYN", "TCP_KIND_SCALE", "b_debug",
}) do
    base[name] = engine[name]
end

-- Use the pinned nfqws2 helpers for computation and the current packet context.
-- Functions with engine-wide state or host I/O need an explicit scope.
for _, name in ipairs({
    "DLOG_ERR", "DLOG_CONDUP", "ntop", "pton",
    "bitlshift", "bitrshift", "bitand", "bitor", "bitxor", "bitget", "bitset",
    "bitnot", "bitnot8", "bitnot16", "bitnot24", "bitnot32", "bitnot48",
    "u8", "u16", "u24", "u32", "u48", "u8add", "u16add", "u24add", "u32add", "u48add",
    "bu8", "bu16", "bu24", "bu32", "bu48", "swap16", "swap24", "swap32", "swap48",
    "divint", "brandom", "brandom_az", "brandom_az09", "bcryptorandom", "bxor", "bor", "band",
    "hash", "aes", "aes_gcm", "aes_ctr", "hkdf", "parse_hex",
    "instance_cutoff", "lua_cutoff", "execution_plan", "execution_plan_cancel", "raw_packet",
    "direction_check", "direction_cutoff_opposite", "instance_cutoff_shim", "find_tcp_option",
    "uname", "clock_gettime", "clock_getfloattime", "getpid", "gettid",
    "reconstruct_tcphdr", "reconstruct_udphdr", "reconstruct_icmphdr", "reconstruct_ip6hdr",
    "reconstruct_iphdr", "reconstruct_dissect", "dissect_tcphdr", "dissect_udphdr",
    "dissect_icmphdr", "dissect_ip6hdr", "dissect_iphdr", "dissect",
    "csum_ip4_fix", "csum_tcp_fix", "csum_udp_fix", "csum_icmp_fix",
    "get_source_ip", "get_ifaddrs",
    "resolve_pos", "resolve_multi_pos", "resolve_range", "tls_mod",
    "pattern", "zero_based_pos", "delete_pos_1", "genhost",
    "payload_check", "replay_first", "replay_drop", "replay_drop_set",
    "rawsend_opts", "rawsend_opts_base", "reconstruct_opts",
    "gunzip_init", "gunzip_end", "gunzip_inflate", "gzip_init", "gzip_end", "gzip_deflate",
    "localtime", "gmtime", "timelocal", "timegm",
}) do
    base[name] = engine[name]
end
for _, name in ipairs({"math", "string", "table", "utf8"}) do
    local copy = {}
    for k, v in pairs(engine[name]) do copy[k] = v end
    base[name] = copy
end
base.os = {clock = os.clock, date = os.date, difftime = os.difftime, time = os.time}
base.getmetatable = function(value)
    if type(value) == "table" then return getmetatable(value) end
end
base.DLOG = function(message)
    if type(message) == "string" then
        DLOG("managed Lua: " .. message:sub(1, 240):gsub("%c", " "))
    end
end

local env = setmetatable({}, {__index = base, __metatable = false})
env._G = env

local function rebind_pinned_helper(name, scope)
    local fn = engine[name]
    if type(fn) ~= "function" then
        error("incompatible pinned Zapret Lua helper: " .. name, 2)
    end
    -- Only the pinned helper's _ENV is rebound, never uploaded bytecode.
    return assert(load(string.dump(fn), "@zapret-lib/" .. name, "b", scope))
end

-- The original library resolves blobs and TLS substitutions via _G. Keep
-- those lookups in the strategy environment, not the engine's global assets.
local blob_scope = setmetatable({_G = env}, {__index = env})
for _, name in ipairs({"blob", "blob_exist", "blob_or_def", "tls_mod_shim"}) do
    base[name] = function(...)
        local helper = rebind_pinned_helper(name, blob_scope)
        base[name] = helper
        return helper(...)
    end
end

local function solovey_scope_timers(binding)
    local prefix = "solovey-managed:" .. binding .. ":"
    local callbacks = setmetatable({}, {__mode = "k"})
    local function timer_key(name)
        if type(name) ~= "string" and type(name) ~= "number" then
            error("managed timer name must be a string or number", 3)
        end
        return prefix .. name
    end
    base.timer_set = function(name, callback, ...)
        if type(callback) == "string" then
            callback = rawget(env, callback)
        end
        if type(callback) ~= "function" then error("unknown managed timer function", 2) end
        local fire = function(scoped_name, data)
            return callback(scoped_name:sub(#prefix + 1), data)
        end
        callbacks[fire] = callback
        return engine.timer_set(timer_key(name), fire, ...)
    end
    base.timer_del = function(name)
        return engine.timer_del(timer_key(name))
    end
    base.timer_info = function(name)
        local info = engine.timer_info(timer_key(name))
        if info then
            info.name = info.name:sub(#prefix + 1)
            info.func = callbacks[info.func]
        end
        return info
    end
    base.timer_enum = function()
        local names = {}
        for _, name in ipairs(engine.timer_enum()) do
            if name:sub(1, #prefix) == prefix then
                names[#names + 1] = name:sub(#prefix + 1)
            end
        end
        return names
    end
end
local loaded = {}
base.require = function(name)
    local value = loaded[name]
    if value == nil then error("unselected or not yet loaded managed Lua dependency", 2) end
    return value
end

local function solovey_load(id, source)
    -- Match Lua's file loader while retaining the original bytes in storage.
    if source:sub(1, 3) == "\239\187\191" then source = source:sub(4) end
    if source:sub(1, 1) == "#" then
        local line_end = source:find("\n", 1, true)
        source = line_end and source:sub(line_end) or "\n"
    end
    local chunk = assert(load(source, "@managed/" .. id .. ".lua", "t", env))
    local result = chunk()
    if result == nil then result = true end
    loaded[id] = result
end

-- The callback can inspect the selected packet and choose its own verdict.
-- Never hand it a reference to shared conntrack state from built-in actions.
local function packet_view(value, seen)
    local kind = type(value)
    if kind == "string" or kind == "number" or kind == "boolean" then return value end
    if kind ~= "table" then return nil end
    if seen[value] then return seen[value] end
    local result = {}
    seen[value] = result
    for key, field in next, value do
        local keytype = type(key)
        if key ~= "lua_state" and (keytype == "string" or keytype == "number") then
            result[key] = packet_view(field, seen)
        end
    end
    return result
end

local flow_states = setmetatable({}, {__mode = "k"})

local function action_view(desync)
    local view = packet_view(desync, {})
    if desync and desync.track and type(desync.track.lua_state) == "table" then
        local flow = desync.track.lua_state
        if not flow_states[flow] then flow_states[flow] = {} end
        view.track.lua_state = flow_states[flow]
    end
    return view
end

local function same_pair(before, after, a, b)
    if before == nil or after == nil then return before == after end
    return before[a] == after[a] and before[b] == after[b]
end

local function same_flow(before, after)
    return before.l4proto == after.l4proto and before.frag_off == after.frag_off
        and same_pair(before.ip, after.ip, "ip_src", "ip_dst")
        and same_pair(before.ip6, after.ip6, "ip6_src", "ip6_dst")
        and same_pair(before.tcp, after.tcp, "th_sport", "th_dport")
        and same_pair(before.udp, after.udp, "uh_sport", "uh_dport")
end

local active_packet

local function send_for_action(wire, options)
    local original = active_packet and active_packet.dis
    if not original or not (original.tcp or original.udp) then
        error("managed raw send requires an active TCP or UDP action", 3)
    end
    local outgoing = dissect(wire)
    if not outgoing or not same_flow(original, outgoing) then
        error("managed raw send changes the admitted flow", 3)
    end
    if options == nil then return engine.rawsend(wire) end
    if type(options) ~= "table" then error("invalid managed raw send options", 3) end
    local repeats, mark, device = options.repeats, options.fwmark, options.ifout
    if (mark ~= nil and mark ~= 0 and mark ~= active_packet.fwmark) or
        (device ~= nil and device ~= active_packet.ifout) then
        error("managed raw send changes the admitted mark or device", 3)
    end
    return engine.rawsend(wire, {repeats = repeats, fwmark = mark, ifout = device})
end
base.rawsend = send_for_action
base.rawsend_dissect = function(packet, options, reconstruct_options)
    if not active_packet then error("managed raw send requires an active packet action", 2) end
    return send_for_action(reconstruct_dissect(packet, reconstruct_options), options)
end

local scoped_segmented
base.rawsend_payload_segmented = function(...)
    if not active_packet then error("managed raw send requires an active packet action", 2) end
    if not scoped_segmented then
        -- Run native segmentation through the admitted sender and callbacks.
        local helpers = setmetatable({_G = env, rawsend = send_for_action,
            rawsend_dissect = base.rawsend_dissect}, {__index = engine})
        for _, name in ipairs({"rawsend_payload_segmented", "rawsend_dissect_segmented",
            "rawsend_dissect_ipfrag", "apply_fooling"}) do
            helpers[name] = rebind_pinned_helper(name, helpers)
        end
        scoped_segmented = helpers.rawsend_payload_segmented
    end
    return scoped_segmented(...)
end

local function finish_action(desync, view, ...)
    local verdict = ...
    if select("#", ...) > 1 then error("multiple packet verdicts") end
    if verdict == nil then return nil end
    if math.type(verdict) ~= "integer" or verdict & ~(VERDICT_MASK | VERDICT_PRESERVE_NEXT) ~= 0 then
        error("invalid packet verdict")
    end
    local action = verdict & VERDICT_MASK
    if action == VERDICT_MODIFY then
        -- nfqws2 reconstructs from its own dissect table outside the callback.
        -- Validate a plain copy first; never publish a script-owned reference.
        local original = desync.dis
        local edited = packet_view(rawget(view, "dis"), {})
        local preserve = verdict & VERDICT_PRESERVE_NEXT ~= 0
        local wire = reconstruct_dissect(edited, {ip6_preserve_next = preserve})
        if not same_flow(original, dissect(wire)) then error("packet edit changes the admitted flow") end
        -- Another action in this IPv6 chain can set the aggregate preserve flag.
        if original.ip6 and not preserve then
            local preserved = reconstruct_dissect(edited, {ip6_preserve_next = true})
            if not same_flow(original, dissect(preserved)) then error("packet edit changes the admitted flow") end
        end
        desync.dis = edited
    elseif action ~= VERDICT_PASS and action ~= VERDICT_DROP then
        error("invalid packet verdict")
    end
    return verdict
end

local function solovey_bind(entry, name)
    local callback = rawget(env, name)
    if type(callback) ~= "function" then error("managed Lua function not found: " .. name) end
    if engine[entry] ~= nil then error("duplicate managed Lua entry") end
    local reported = false
    local function run(ctx, desync)
        local view = action_view(desync)
        active_packet = desync
        return finish_action(desync, view, callback(ctx, view))
    end
    engine[entry] = function(ctx, desync)
        local ok, verdict = pcall(run, ctx, desync)
        active_packet = nil
        if ok then return verdict end
        if not reported then
            reported = true
            DLOG_ERR("managed Lua action failed, returned an invalid verdict or produced an invalid packet edit: " .. name)
        end
        return VERDICT_DROP
    end
end

-- Local adapter for the on-packet portion of the pinned Zapret2 code.
-- No scheduler, network handles, or kernel state enter the comparison.
TH_SYN, TH_ACK = 2, 16
TCP_KIND_SCALE = 3
VERDICT_MODIFY = 2
function bitand(a, b) return a & b end
function u8(bytes) return string.byte(bytes) end
function bu8(value) return string.char(value) end
function DLOG(_) end
function instance_cutoff_shim(_, _) end
dofile(assert(arg[1], "pass the path to vendor/zapret2/wsize.lua"))

local cases = {
    -- name, TCP flags, window, existing scale, requested window and scale
    {"both",          18, 64240,  7, 4096,  2},
    {"window-only",   18, 64240,  7, 4096, "-"},
    {"scale-only",    18, 64240,  7,  "-",  2},
    {"scale-missing", 18, 64240, "-", "-",  2},
    {"scale-equal",   18, 64240,  7,  "-",  7},
    {"scale-higher",  18, 64240,  7,  "-",  8},
    {"window-equal",  18, 64240,  7, 64240, "-"},
    {"window-zero",   18, 64240, "-", 0,    "-"},
    {"max-window",    18, 0,      0, 65535, 14},
    {"scale-zero",    18, 64240, 14,  "-",  0},
    {"ecn",          210, 64240,  7, 4096,  2},
    {"syn",            2, 64240,  7, 4096,  2},
    {"ack",           16, 64240,  7, 4096,  2},
}
print("# name\tflags\told_window\told_scale\twindow\tscale\tmodify\tresult_window\tresult_scale")
for _, case in ipairs(cases) do
    local name, flags, old_window, old_scale, window, scale = table.unpack(case)
    local tcp = {th_flags = flags, th_win = old_window, options = {}}
    if old_scale ~= "-" then
        tcp.options[1] = {kind = TCP_KIND_SCALE, data = bu8(old_scale)}
    end
    local options = {}
    if window ~= "-" then options.wsize = tostring(window) end
    if scale ~= "-" then options.scale = tostring(scale) end
    local verdict = wsize(nil, {dis = {tcp = tcp}, arg = options})
    local result_scale = tcp.options[1] and u8(tcp.options[1].data) or "-"
    print(table.concat({name, flags, old_window, old_scale, window, scale,
        verdict == VERDICT_MODIFY and 1 or 0, tcp.th_win, result_scale}, "\t"))
end

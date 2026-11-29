function find_tcp_option(options, kind)
    if options then
        for i, opt in ipairs(options) do
            if opt.kind==kind then return i end
        end
    end
    return nil
end

function wsize_rewrite(dis, arg)
    local b = false
    if arg.wsize then
        local wsize = tonumber(arg.wsize)
        DLOG("wsize_rewrite: window size "..dis.tcp.th_win.." => "..wsize)
        dis.tcp.th_win = tonumber(arg.wsize)
        b = true
    end
    if arg.scale then
        local scale = tonumber(arg.scale)
        local i = find_tcp_option(dis.tcp.options, TCP_KIND_SCALE)
        if i then
            local oldscale = u8(dis.tcp.options[i].data)
            if scale>oldscale then
                DLOG("wsize_rewrite: not increasing scale factor")
            elseif scale<oldscale then
                DLOG("wsize_rewrite: scale factor "..oldscale.." => "..scale)
                dis.tcp.options[i].data = bu8(scale)
                b = true
            end
        end
    end
    return b
end

function wsize(ctx, desync)
    if desync.dis.tcp then
        if bitand(desync.dis.tcp.th_flags, TH_SYN + TH_ACK) == (TH_SYN + TH_ACK) then
            if wsize_rewrite(desync.dis, desync.arg) then
                return VERDICT_MODIFY
            end
        else
            instance_cutoff_shim(ctx, desync) -- mission complete
        end
    else
        -- do not cutoff on related icmp
        if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
    end
end

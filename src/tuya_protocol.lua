local cosock = require("cosock")
local socket = cosock.socket
local json = require("dkjson")
local aes = require("aes")
local tuya35 = require("tuya35")
local capabilities = require("st.capabilities")
local log = require("log")

local tuya_lan = {}
local sequence_num = 1

local PORT = 6668
local CMD = tuya35.CMD
local VERSION_HEADER_35 = "3.5" .. string.rep("\0", 12)

-- Persistent-session tuning (protocol 3.5)
local CONNECT_TIMEOUT    = 3    -- s, TCP connect + session-key negotiation
local READ_TICK          = 1    -- s, reader wake-up granularity (also send timeout)
local HEARTBEAT_INTERVAL = 10   -- s, keeps the device from dropping the idle session
local DEAD_AFTER         = 25   -- s without any frame from the device => reconnect
local ACK_TIMEOUT        = 2    -- s for the device to answer a command before we reconnect + resend
local QUEUE_MAX_AGE      = 10   -- s, commands queued while offline are dropped after this
local BACKOFF            = { 1, 2, 5, 10, 30, 60 } -- s between failed reconnect attempts
local MIN_HEALTHY_SESSION = 10  -- s; a session dying sooner counts as a failed attempt

-- protocolVersion preference stores word-char-only keys (SmartThings enum
-- options can't contain "."); translate to the dotted version string used
-- internally everywhere else in this driver. Single source of truth so
-- command_handlers.lua / init.lua don't each keep their own copy.
local VERSION_MAP = { v33 = "3.3", v35 = "3.5" }
function tuya_lan.resolve_version(prefs)
  return VERSION_MAP[prefs and prefs.protocolVersion] or "3.3"
end

local function now() return socket.gettime() end

local function calculate_crc32(data)
  local crc = 0xFFFFFFFF
  for i = 1, #data do
    local byte = string.byte(data, i)
    crc = crc ~ byte
    for _ = 1, 8 do
      local mask = -(crc & 1)
      crc = (crc >> 1) ~ (0xEDB88320 & mask)
    end
  end
  return ~crc & 0xFFFFFFFF
end

local function pkcs7_pad(str)
  local block_size = 16
  local pad_len = block_size - (#str % block_size)
  return str .. string.rep(string.char(pad_len), pad_len)
end

local function encrypt_payload(payload_str, local_key)
  local padded = pkcs7_pad(payload_str)
  return aes.encrypt_ecb(padded, local_key)
end

-- Extracts the dps table from a decoded status-reply JSON object. v3.4/3.5
-- devices nest it as {"data":{"dps":{...}}}; v3.3 devices send {"dps":{...}}
-- directly.
local function extract_dps(reply)
  if type(reply) ~= "table" then return nil end
  if type(reply.dps) == "table" then return reply.dps end
  if type(reply.data) == "table" and type(reply.data.dps) == "table" then return reply.data.dps end
  return nil
end

-- Tuya DP 23 (0-1000) <-> SmartThings Kelvin, same 2700K-6500K scale as the
-- setColorTemperature handler.
local function tuya_to_kelvin(v)
  return math.floor(2700 + (v / 1000) * (6500 - 2700) + 0.5)
end

-- Fan rotation direction: Tuya DP 63 ("forward" / "reverse") <-> the
-- SmartThings "mode" capability on its own child device ("direction"), kept
-- separate so the existing fan device's profile never has to change.
tuya_lan.DIRECTION_MODES = { "Forward", "Reverse" }
local DIRECTION_TO_TUYA = { Forward = "forward", Reverse = "reverse" }
local DIRECTION_FROM_TUYA = { forward = "Forward", reverse = "Reverse" }

function tuya_lan.direction_to_tuya(mode)
  return DIRECTION_TO_TUYA[mode]
end

function tuya_lan.emit_direction(direction_child, mode)
  direction_child:emit_event(capabilities.mode.mode(mode))
end

-- Fan device "Reverse direction" component (switch: on = reverse). No-op
-- until SmartThings has moved the fan device to the profile that has it.
function tuya_lan.emit_reverse(fan_child, reverse)
  local comp = fan_child.profile and fan_child.profile.components
    and fan_child.profile.components.reverse
  if comp then
    fan_child:emit_component_event(comp,
      reverse and capabilities.switch.switch.on() or capabilities.switch.switch.off())
  end
end

function tuya_lan.process_incoming_dps(parent_device, dps)
  if not parent_device or not dps then return end

  local light_child, fan_child, direction_child = nil, nil, nil
  for _, child in ipairs(parent_device:get_child_list()) do
    local key = child.parent_assigned_child_key
    if key == "light" then light_child = child
    elseif key == "fan" then fan_child = child
    elseif key == "direction" then direction_child = child end
  end

  if dps["20"] ~= nil and light_child then
    light_child:emit_event(capabilities.switch.switch(dps["20"] and "on" or "off"))
  end
  if type(dps["22"]) == "number" and light_child then
    light_child:emit_event(capabilities.switchLevel.level(math.max(0, math.min(100, dps["22"]))))
  end
  if type(dps["23"]) == "number" and light_child then
    light_child:emit_event(capabilities.colorTemperature.colorTemperature(tuya_to_kelvin(dps["23"])))
  end
  if dps["60"] ~= nil and fan_child then
    fan_child:emit_event(capabilities.switch.switch(dps["60"] and "on" or "off"))
  end
  if type(dps["62"]) == "number" and fan_child then
    fan_child:emit_event(capabilities.fanSpeed.fanSpeed(dps["62"]))
  end
  if dps["63"] ~= nil then
    local mode = DIRECTION_FROM_TUYA[dps["63"]]
    if mode then
      if fan_child then tuya_lan.emit_reverse(fan_child, mode == "Reverse") end
      if direction_child then tuya_lan.emit_direction(direction_child, mode) end
    else
      log.warn("Unknown fan direction value from device (DP 63): " .. tostring(dps["63"]))
    end
  end
end

--------------------------------------------------------------------------------
-- Shared low-level socket helpers
--------------------------------------------------------------------------------
local function recv_exact(tcp, n)
  local buf = {}
  local have = 0
  while have < n do
    local chunk, err = tcp:receive(n - have)
    if not chunk or #chunk == 0 then
      return nil, err or "connection closed"
    end
    buf[#buf + 1] = chunk
    have = have + #chunk
  end
  return table.concat(buf)
end

local function recv_6699_frame(tcp)
  local header, err = recv_exact(tcp, 18)
  if not header then return nil, err end
  local prefix, _unknown, _seqno, _cmd, length = string.unpack(">IHIII", header)
  if prefix ~= 0x00006699 then
    return nil, string.format("unexpected frame prefix 0x%08X", prefix)
  end
  local rest, err2 = recv_exact(tcp, length + 4) -- body (iv+ciphertext+tag) + suffix
  if not rest then return nil, err2 end
  return header .. rest
end

-- Disable Nagle's algorithm. Tuya messages are tiny and latency-sensitive;
-- with Nagle on, a packet sent right after another one (e.g. the command
-- right after the session-key FINISH) is held back until the device ACKs the
-- first one, which embedded TCP stacks typically delay by up to ~250 ms.
local function set_nodelay(tcp)
  pcall(tcp.setoption, tcp, "tcp-nodelay", true)
end

--------------------------------------------------------------------------------
-- Protocol 3.3: plain AES-128-ECB, single fire-and-forget packet.
--------------------------------------------------------------------------------
local function pack_message_33(cmd, payload_str, local_key, prepend_header)
  local ciphertext = encrypt_payload(payload_str, local_key)

  local data_payload = ciphertext
  if prepend_header then
    data_payload = "3.3" .. string.rep("\0", 12) .. ciphertext
  end

  local prefix = 0x000055AA
  local length = #data_payload + 8

  local header = string.pack(">I4I4I4I4", prefix, sequence_num, cmd, length)
  sequence_num = (sequence_num + 1) % 0xFFFFFFFF

  local buffer_without_crc = header .. data_payload
  local crc = calculate_crc32(buffer_without_crc)
  local suffix = 0x0000AA55

  return buffer_without_crc .. string.pack(">I4I4", crc, suffix)
end

local function send_33(tcp, dev_id, key, dps)
  local payload_table = {
    devId = dev_id,
    gwId = dev_id,
    uid = dev_id,
    t = tostring(math.floor(os.time())),
    dps = dps
  }
  local payload_str = json.encode(payload_table)
  local packet = pack_message_33(0x07, payload_str, key, true) -- CONTROL, with version header
  tcp:send(packet)
  return true
end

-- One-shot (connection per command) path, used for protocol 3.3 only.
-- Protocol 3.5 goes through the persistent session below.
function tuya_lan.send_command(ip, dev_id, key, dps, version)
  version = version or "3.3"

  if not key or #key ~= 16 then
    log.error(string.format(
      "Tuya Local Key must be exactly 16 characters (got %d). Check that Device ID and Local Key preferences aren't swapped.",
      key and #key or 0))
    return false
  end
  if version ~= "3.3" then
    log.error("send_command: unsupported one-shot protocol " .. tostring(version))
    return false
  end

  local ok, result = pcall(function()
    local tcp = socket.tcp()
    tcp:settimeout(3)

    local success, connect_err = tcp:connect(ip, PORT)
    if not success then
      log.error(string.format("Tuya LAN Connection failed to %s: %s", ip, tostring(connect_err)))
      tcp:close()
      return false
    end
    set_nodelay(tcp)

    send_33(tcp, dev_id, key, dps)
    tcp:close()
    return true
  end)

  if not ok then
    log.error(string.format("Tuya socket execution error: %s", tostring(result)))
    return false
  end

  return result
end

--------------------------------------------------------------------------------
-- Protocol 3.5: session-key negotiation (HMAC-SHA256) + AES-128-GCM framed
-- messages (0x6699 prefix). See tuya35.lua for the wire-format details.
--------------------------------------------------------------------------------

-- Negotiates a fresh session key on an already-connected socket.
-- Returns session_key  OR  nil, err
local function negotiate_35(tcp, key)
  local pkt1, local_nonce = tuya35.negotiate_step1(1, key)
  tcp:send(pkt1)

  local frame2, err = recv_6699_frame(tcp)
  if not frame2 then
    return nil, "no session key response from device: " .. tostring(err)
  end

  local _seqno2, cmd2, _retcode2, payload2, uerr = tuya35.unpack(frame2, key)
  if not payload2 then
    return nil, "failed to decrypt session key response (wrong local key?): " .. tostring(uerr or cmd2)
  end
  if cmd2 ~= CMD.SESS_KEY_NEG_RESP then
    return nil, "unexpected response cmd " .. tostring(cmd2) .. " during session negotiation"
  end

  local finish_payload, remote_nonce, negerr = tuya35.negotiate_step3(payload2, local_nonce, key)
  if not finish_payload then
    return nil, "session key negotiation failed: " .. tostring(negerr)
  end

  local pkt3 = tuya35.pack(2, CMD.SESS_KEY_NEG_FINISH, finish_payload, key, nil)
  tcp:send(pkt3)

  return tuya35.negotiate_finalize(local_nonce, remote_nonce, key)
end

--------------------------------------------------------------------------------
-- Persistent 3.5 session
--
-- Previously every button press opened a new TCP connection, ran the 3-step
-- session-key handshake, sent the command and waited for the reply. Over
-- Wi-Fi that is 3 sequential round trips to a power-saving MCU before the
-- command even leaves the hub, plus occasional 1 s TCP SYN retransmits —
-- hence 0.5-2 s latency.
--
-- Now one supervisor coroutine per parent device keeps a single session open:
--   * connect + negotiate once, then send heartbeats every HEARTBEAT_INTERVAL
--   * a command is one encrypted packet written to the already-open socket
--   * frames pushed by the device (command replies, DP changes made with the
--     physical remote / wall switch, query replies) update the child devices
--   * if the device doesn't answer a command within ACK_TIMEOUT, or goes
--     silent for DEAD_AFTER, the session is rebuilt and the command resent
--   * commands issued while offline are queued (max QUEUE_MAX_AGE) and sent
--     as soon as the session is back
--
-- Concurrency rules (cosock): only the supervisor coroutine ever reads from
-- the socket; sends from any coroutine go through a small lock so two
-- coroutines never block on the same socket direction at once.
--------------------------------------------------------------------------------
local conns = {} -- [parent device id] = conn

local function prefs_creds(device)
  local p = device.preferences or {}
  return p.deviceIp, p.deviceId, p.localKey, tuya_lan.resolve_version(p)
end

local function creds_problem(ip, dev_id, key)
  if not (ip and dev_id and key) or #ip == 0 or #dev_id == 0 or #key == 0
     or ip == "iptochange" or dev_id == "idtochange" or key == "localkeytochange" then
    return "credentials not yet configured"
  end
  if #key ~= 16 then
    return string.format(
      "Local Key must be exactly 16 characters (got %d) — check that Device ID and Local Key aren't swapped.", #key)
  end
  return nil
end

local function control_payload(dps)
  -- v3.4/3.5 CONTROL_NEW schema: no devId/uid; "t" must be a JSON number.
  return json.encode({ protocol = 5, t = math.floor(os.time()), data = { dps = dps } })
end

-- Device -> hub payloads may start with a 4-byte return code and/or the
-- 15-byte "3.5\0..." version header before the JSON body.
local function split_payload(p)
  local retcode = 0
  if #p >= 4 and p:sub(1, 1) ~= "{" and p:sub(1, 3) ~= "3.5" then
    retcode = string.unpack(">I4", p)
    p = p:sub(5)
  end
  if p:sub(1, 3) == "3.5" then p = p:sub(16) end
  return retcode, p
end

local function send_frame(conn, cmd, payload, with_header)
  -- wait (briefly) if another coroutine is mid-send on this socket
  local deadline = now() + READ_TICK
  while conn.sending and now() < deadline do socket.sleep(0.01) end
  if conn.sending then return false, "socket busy" end

  local sock, session_key = conn.sock, conn.session_key
  if not sock then return false, "not connected" end

  conn.seq = conn.seq + 1
  local pkt = tuya35.pack(conn.seq, cmd, payload, session_key, with_header and VERSION_HEADER_35 or nil)
  conn.sending = true
  local ok, sent, err = pcall(sock.send, sock, pkt)
  conn.sending = false
  if not ok then return false, tostring(sent) end
  if not sent then return false, tostring(err) end
  conn.last_tx = now()
  return true
end

-- Acknowledgement tracking. conn.inflight is a FIFO of every CONTROL_NEW
-- not yet answered: { at = send time, dps = ..., retried = bool }. The device
-- answers each command with a CONTROL_NEW reply, in order; anything still in
-- the FIFO when the session dies is resent once after reconnecting.
local function send_control(conn, dps, retried)
  local ok, err = send_frame(conn, CMD.CONTROL_NEW, control_payload(dps), true)
  if not ok then return false, err end
  local copy = {}
  for k, v in pairs(dps) do copy[k] = v end
  conn.inflight[#conn.inflight + 1] = { at = now(), dps = copy, retried = retried }
  return true
end

-- true if `dps` (reported by the device) already has every value in `wanted`
local function covers(dps, wanted)
  for k, v in pairs(wanted) do
    if dps[k] ~= v then return false end
  end
  return true
end

local function enqueue(conn, dps, retried, at)
  table.insert(conn.queue, { dps = dps, at = at or now(), retried = retried })
end

local function drop_stale(conn)
  local t, kept = now(), {}
  for _, e in ipairs(conn.queue) do
    if t - e.at <= QUEUE_MAX_AGE then
      kept[#kept + 1] = e
    else
      log.warn("[tuya] dropping a command queued while the device was unreachable")
    end
  end
  conn.queue = kept
end

-- Sends the commands queued while the session was down, in order.
local function flush_queue(conn)
  drop_stale(conn)
  while #conn.queue > 0 do
    local e = conn.queue[1]
    local ok, err = send_control(conn, e.dps, e.retried)
    if not ok then return false, err end
    table.remove(conn.queue, 1)
  end
  return true
end

local function send_query(conn)
  local ok, err = send_frame(conn, CMD.DP_QUERY_NEW, "{}", false)
  if ok then conn.want_query = false end
  return ok, err
end

local function send_heartbeat(conn)
  local payload = json.encode({ gwId = conn.dev_id, devId = conn.dev_id })
  return send_frame(conn, CMD.HEART_BEAT, payload, false)
end

local function open_session(conn)
  local tcp = socket.tcp()
  tcp:settimeout(CONNECT_TIMEOUT)
  local ok, err = tcp:connect(conn.ip, PORT)
  if not ok then
    tcp:close()
    return nil, "connect failed: " .. tostring(err)
  end
  set_nodelay(tcp)
  local session_key, nerr = negotiate_35(tcp, conn.key)
  if not session_key then
    tcp:close()
    return nil, nerr
  end
  tcp:settimeout(READ_TICK)
  return tcp, session_key
end

-- Reads one frame. Returns frame, or nil + "idle" when nothing arrived
-- during READ_TICK, or nil + error when the connection is unusable.
local function read_frame(sock)
  local header, err, partial = sock:receive(18)
  if not header then
    if err ~= "timeout" then return nil, tostring(err) end
    if partial == nil or #partial == 0 then return nil, "idle" end
    local rest, err2 = recv_exact(sock, 18 - #partial)
    if not rest then return nil, "incomplete frame header: " .. tostring(err2) end
    header = partial .. rest
  end
  local prefix, _, _, _, length = string.unpack(">IHIII", header)
  if prefix ~= 0x00006699 then
    return nil, string.format("unexpected frame prefix 0x%08X", prefix)
  end
  if length > 8192 then return nil, "frame too large" end
  local rest, err3 = recv_exact(sock, length + 4)
  if not rest then return nil, "incomplete frame body: " .. tostring(err3) end
  return header .. rest
end

local function handle_frame(conn, frame)
  local seq, cmd, _, plaintext = tuya35.unpack(frame, conn.session_key, false)
  if not seq then
    return false, "could not decrypt frame from device: " .. tostring(cmd)
  end
  conn.last_rx = now() -- any frame proves the session is alive

  if cmd == CMD.HEART_BEAT then return true end

  if cmd == CMD.CONTROL_NEW then
    -- reply to our oldest unacknowledged command
    table.remove(conn.inflight, 1)
  end

  local retcode, body = split_payload(plaintext)
  if retcode ~= 0 then
    log.warn(string.format("[tuya] device replied with retcode %d to cmd 0x%02X: %s", retcode, cmd, body))
  end
  if body:sub(1, 1) == "{" then
    local obj = json.decode(body)
    local dps = extract_dps(obj)
    if dps then
      -- commands whose values the device now reports were applied: stop
      -- tracking them (also covers firmware that only pushes STATUS)
      if #conn.inflight > 0 then
        local still = {}
        for _, e in ipairs(conn.inflight) do
          if not covers(dps, e.dps) then still[#still + 1] = e end
        end
        conn.inflight = still
        -- A reply produced before our command reached the device (e.g. a
        -- status query answered just before) still carries the old values;
        -- don't let it overwrite what the app shows for DPs still in flight.
        if #still > 0 then
          local fresh = {}
          for k, v in pairs(dps) do
            local stale = false
            for _, e in ipairs(still) do
              if e.dps[k] ~= nil and e.dps[k] ~= v then stale = true; break end
            end
            if not stale then fresh[k] = v end
          end
          dps = fresh
        end
      end
      log.debug(string.format("[tuya] cmd 0x%02X dps: %s", cmd, body))
      local ok, perr = pcall(tuya_lan.process_incoming_dps, conn.device, dps)
      if not ok then log.warn("[tuya] failed to apply device state: " .. tostring(perr)) end
    end
  end
  return true
end

local function read_loop(conn, gen, sock)
  while conn.gen == gen and conn.sock == sock do
    local frame, err = read_frame(sock)
    if frame then
      local ok, herr = handle_frame(conn, frame)
      if not ok then return herr end
    elseif err ~= "idle" then
      return err
    end

    if conn.gen ~= gen or conn.sock ~= sock then break end
    local t = now()
    if conn.inflight[1] and t - conn.inflight[1].at > ACK_TIMEOUT then
      return string.format("no reply to command within %ds", ACK_TIMEOUT)
    end
    if t - conn.last_rx > DEAD_AFTER then
      return string.format("device silent for %ds", DEAD_AFTER)
    end
    if #conn.queue > 0 then
      local ok, ferr = flush_queue(conn)
      if not ok then return "send failed: " .. tostring(ferr) end
    end
    if conn.want_query then
      local ok, qerr = send_query(conn)
      if not ok then return "send failed: " .. tostring(qerr) end
    end
    if t - conn.last_tx >= HEARTBEAT_INTERVAL then
      local ok, herr = send_heartbeat(conn)
      if not ok then return "heartbeat failed: " .. tostring(herr) end
    end
  end
  if conn.gen ~= gen then return "session stopped" end
  return "socket dropped after a failed send"
end

-- Wait before the next reconnect attempt. While a button press is queued
-- (kept at most QUEUE_MAX_AGE), retry at least every 2 s so it goes out soon
-- after the fan is reachable again; otherwise back off progressively.
local function retry_delay(conn, failures)
  local delay = BACKOFF[math.min(failures, #BACKOFF)]
  if #conn.queue > 0 then delay = math.min(delay, 2) end
  return delay
end

-- Sleeps `delay` seconds, returning early if a command needs the connection.
local function backoff_wait(conn, gen, delay)
  local deadline = now() + delay
  while conn.gen == gen and not conn.kick and now() < deadline do
    socket.sleep(0.2)
  end
  conn.kick = false
end

local function supervise(conn, gen)
  local failures = 0
  while conn.gen == gen do
    conn.state = "connecting"
    local okp, sock, sk_or_err = pcall(open_session, conn)
    if conn.gen ~= gen then
      if okp and sock then pcall(sock.close, sock) end
      break
    end

    if not (okp and sock) then
      local err = okp and sk_or_err or sock
      failures = failures + 1
      conn.state = "disconnected"
      drop_stale(conn)
      local delay = retry_delay(conn, failures)
      log.warn(string.format("[tuya] cannot open session with %s (%s); retrying in %ds",
        conn.ip, tostring(err), delay))
      backoff_wait(conn, gen, delay)
    else
      local opened_at = now()
      conn.sock, conn.session_key, conn.seq = sock, sk_or_err, 2
      conn.inflight, conn.sending, conn.kick = {}, false, false
      conn.last_rx, conn.last_tx = now(), now()
      conn.state = "connected"
      log.info(string.format("[tuya] persistent session open with %s (protocol 3.5)", conn.ip))

      flush_queue(conn)
      send_query(conn) -- (re)sync child states with the real device state

      local okr, reason = pcall(read_loop, conn, gen, sock)
      if not okr then reason = "reader error: " .. tostring(reason) end

      if conn.sock == sock then conn.sock, conn.session_key = nil, nil end
      pcall(sock.close, sock)
      if conn.gen ~= gen then break end
      conn.state = "disconnected"
      local lived = now() - opened_at
      log.info(string.format("[tuya] session with %s closed after %.1fs (%s)", conn.ip, lived, tostring(reason)))

      local lost = conn.inflight
      conn.inflight = {}
      for _, e in ipairs(lost) do
        if not e.retried then
          log.warn("[tuya] a command was not acknowledged; it will be resent after reconnecting")
          enqueue(conn, e.dps, true, e.at)
        else
          log.warn("[tuya] giving up on a command that was not acknowledged twice")
        end
      end
      if lived >= MIN_HEALTHY_SESSION then
        failures = 0 -- healthy session that dropped: reconnect right away
      else
        -- The device keeps dropping the session right after it opens: slow
        -- down instead of hammering its Wi-Fi module with reconnects.
        failures = failures + 1
        local delay = retry_delay(conn, failures)
        log.warn(string.format("[tuya] session dropped quickly (%d in a row); reconnecting in %ds",
          failures, delay))
        backoff_wait(conn, gen, delay)
      end
    end
  end
  conn.state = "stopped"
end

local function stop_conn(conn)
  conn.gen = conn.gen + 1 -- supervisor/reader notice and exit within READ_TICK
  conn.sock = nil
  conn.state = "stopped"
end

local function check_33(device, ip)
  local ok, result = pcall(function()
    local tcp = socket.tcp()
    tcp:settimeout(3)
    local success, connect_err = tcp:connect(ip, PORT)
    tcp:close()
    if not success then
      log.error(string.format("Tuya connect check: failed to reach %s: %s", ip, tostring(connect_err)))
      return false
    end
    log.info(string.format("Tuya connect check: TCP connection to %s OK (protocol 3.3).", ip))
    return true
  end)
  return ok and result
end

--------------------------------------------------------------------------------
-- Public API (always called with the PARENT device)
--------------------------------------------------------------------------------

-- Starts (or keeps) the persistent session for a parent device. Restarts it
-- only if IP / ID / key / protocol changed. Returns the conn for 3.5, nil
-- otherwise. Safe to call repeatedly (init, infoChanged, commands).
function tuya_lan.start(device)
  local ip, dev_id, key, version = prefs_creds(device)
  local problem = creds_problem(ip, dev_id, key)
  local conn = conns[device.id]

  if problem then
    if conn then stop_conn(conn); conns[device.id] = nil end
    log.info("Tuya session not started: " .. problem)
    return nil
  end

  if version ~= "3.5" then
    if conn then stop_conn(conn); conns[device.id] = nil end
    check_33(device, ip)
    return nil
  end

  if conn and conn.ip == ip and conn.dev_id == dev_id and conn.key == key then
    conn.device = device
    return conn
  end
  if conn then stop_conn(conn) end

  conn = {
    device = device, ip = ip, dev_id = dev_id, key = key,
    gen = 1, state = "disconnected", queue = {}, inflight = {}, seq = 0,
    last_rx = now(), last_tx = now(),
  }
  conns[device.id] = conn
  local gen = conn.gen
  cosock.spawn(function()
    local ok, err = pcall(supervise, conn, gen)
    if not ok then log.error("[tuya] session supervisor crashed: " .. tostring(err)) end
  end, "tuya-session-" .. ip)
  return conn
end

-- Stops the session (device removed / credentials cleared).
function tuya_lan.stop(device)
  local conn = conns[device.id]
  if conn then
    stop_conn(conn)
    conns[device.id] = nil
  end
end

-- Sets DPs on the device. For 3.5 this is a single packet on the open
-- session (or queued until the session is back). Returns true if the command
-- was sent or queued.
function tuya_lan.set_dps(device, dps)
  local ip, dev_id, key, version = prefs_creds(device)
  if version ~= "3.5" then
    return tuya_lan.send_command(ip, dev_id, key, dps, version)
  end

  local conn = tuya_lan.start(device)
  if not conn then return false end

  if conn.state == "connected" then
    local ok, err = send_control(conn, dps, false)
    if ok then return true end
    log.warn("[tuya] send failed (" .. tostring(err) .. "); resending after reconnect")
    if conn.sock then conn.sock = nil end -- reader closes it and reconnects
  end
  enqueue(conn, dps, false)
  conn.kick = true
  return true
end

-- Asks the device for all DPs; the reply is applied by the session reader.
function tuya_lan.request_status(device)
  local ip, dev_id, key, version = prefs_creds(device)
  if version ~= "3.5" then
    return false, "status query not yet implemented for protocol " .. tostring(version)
  end
  local conn = tuya_lan.start(device)
  if not conn then return false, "not configured" end
  if conn.state == "connected" and send_query(conn) then return true end
  conn.want_query = true -- sent as soon as the session is (re)opened
  conn.kick = true
  return true
end

-- exposed for tests
tuya_lan._conns = conns

return tuya_lan

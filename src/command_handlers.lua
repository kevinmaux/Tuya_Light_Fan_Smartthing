local log = require("log")
local capabilities = require("st.capabilities")
-- Assuming you have a local tuya socket/protocol helper module
local tuya = require("tuya_protocol")

local handlers = {}

-- Helper to retrieve parent device reference and Tuya settings
local function get_parent_and_config(device)
  local parent = device
  if device.parent_assigned_child_key ~= nil then
    parent = device:get_parent_device()
  end

  if not parent then
    log.error("Failed to acquire parent device!")
    return nil, nil
  end

  local prefs = parent.preferences
  if not (prefs.deviceIp and prefs.deviceId and prefs.localKey) then
    log.error("Missing Tuya credentials in parent device preferences!")
    return nil, nil
  end

  if #prefs.localKey ~= 16 then
    log.error(string.format(
      "Tuya Local Key must be exactly 16 characters (got %d) — check that Device ID and Local Key aren't swapped.",
      #prefs.localKey))
    return nil, nil
  end

  return parent, prefs
end

--------------------------------------------------------------------------------
-- REFRESH: on-demand status query. Works whether triggered from the parent
-- device or either child — always resolves to the parent's session. The
-- reply is applied to both children by the session reader in tuya_protocol.
--------------------------------------------------------------------------------
function handlers.handle_refresh(driver, device, command)
  local parent, prefs = get_parent_and_config(device)
  if not parent then return end

  log.info(string.format("--> Refreshing status from %s", prefs.deviceIp))
  local ok, err = tuya.request_status(parent)
  if not ok then
    log.warn("Tuya refresh failed: " .. tostring(err))
  end
end

--------------------------------------------------------------------------------
-- SWITCH COMMANDS (DP 20 for Light, DP 60 for Fan)
--------------------------------------------------------------------------------
-- Fan "Reverse direction" component: On = reverse, Off = forward (DP 63)
local function set_fan_reverse(device, reverse)
  local parent = get_parent_and_config(device)
  if not parent then return end
  local value = reverse and "reverse" or "forward"
  log.info(string.format("--> Setting Fan Direction [%s] on [%s] (DP 63)", value, device.label))
  if not tuya.set_dps(parent, { ["63"] = value }) then return end
  tuya.emit_reverse(device, reverse)
end

function handlers.handle_switch_on(driver, device, command)
  if command and command.component == "reverse" then return set_fan_reverse(device, true) end
  local parent, prefs = get_parent_and_config(device)
  if not parent then return end

  local key = device.parent_assigned_child_key or "light"
  local dp_id = (key == "fan") and 60 or 20

  log.info(string.format("--> Sending ON to [%s] via DP %d at IP %s", device.label, dp_id, prefs.deviceIp))

  -- Construct and send Tuya Local Command (DP = true)
  local payload = { [tostring(dp_id)] = true }
  if not tuya.set_dps(parent, payload) then return end

  -- Update tile state
  device:emit_event(capabilities.switch.switch.on())
end

function handlers.handle_switch_off(driver, device, command)
  if command and command.component == "reverse" then return set_fan_reverse(device, false) end
  local parent, prefs = get_parent_and_config(device)
  if not parent then return end

  local key = device.parent_assigned_child_key or "light"
  local dp_id = (key == "fan") and 60 or 20

  log.info(string.format("--> Sending OFF to [%s] via DP %d at IP %s", device.label, dp_id, prefs.deviceIp))

  -- Construct and send Tuya Local Command (DP = false)
  local payload = { [tostring(dp_id)] = false }
  if not tuya.set_dps(parent, payload) then return end

  -- Update tile state
  device:emit_event(capabilities.switch.switch.off())
end

--------------------------------------------------------------------------------
-- LIGHT LEVEL / BRIGHTNESS (DP 22: Range 1 - 100)
--------------------------------------------------------------------------------
function handlers.handle_light_level(driver, device, command)
  local parent, prefs = get_parent_and_config(device)
  if not parent then return end

  local level = math.max(1, math.min(100, command.args.level))
  log.info(string.format("--> Setting Brightness [%d%%] on [%s] (DP 22)", level, device.label))

  local payload = { ["22"] = level }
  if not tuya.set_dps(parent, payload) then return end

  device:emit_event(capabilities.switchLevel.level(level))
end

--------------------------------------------------------------------------------
-- COLOR TEMPERATURE (DP 23: Range 0 - 1000)
--------------------------------------------------------------------------------
function handlers.handle_color_temp(driver, device, command)
  local parent, prefs = get_parent_and_config(device)
  if not parent then return end

  -- Scale SmartThings Kelvin (e.g. 2700K - 6500K) or % to Tuya's 0-1000 range
  local st_temp = command.args.temperature
  local tuya_val = math.floor(((st_temp - 2700) / (6500 - 2700)) * 1000)
  tuya_val = math.max(0, math.min(1000, tuya_val))

  log.info(string.format("--> Setting Color Temp [%dK -> Tuya: %d] (DP 23)", st_temp, tuya_val))

  local payload = { ["23"] = tuya_val }
  if not tuya.set_dps(parent, payload) then return end

  device:emit_event(capabilities.colorTemperature.colorTemperature(st_temp))
end

--------------------------------------------------------------------------------
-- FAN SPEED (DP 62: Range 1 - 6)
--------------------------------------------------------------------------------
function handlers.handle_fan_speed(driver, device, command)
  local parent, prefs = get_parent_and_config(device)
  if not parent then return end

  -- SmartThings fan speed range -> Tuya DP 62 range (1 to 6)
  local raw_speed = command.args.speed
  local tuya_speed = math.max(1, math.min(6, raw_speed))

  log.info(string.format("--> Setting Fan Speed [%d] on [%s] (DP 62)", tuya_speed, device.label))

  local payload = { ["62"] = tuya_speed }
  if not tuya.set_dps(parent, payload) then return end

  device:emit_event(capabilities.fanSpeed.fanSpeed(tuya_speed))
end

--------------------------------------------------------------------------------
-- FAN DIRECTION on the separate "Ceiling Fan Direction" device (mode
-- capability -> DP 63). No longer created; kept only so a device left over
-- from the previous version doesn't break. Delete it in the app.
--------------------------------------------------------------------------------
function handlers.handle_fan_direction(driver, device, command)
  local parent, prefs = get_parent_and_config(device)
  if not parent then return end

  local mode = command.args.mode
  local tuya_value = tuya.direction_to_tuya(mode)
  if not tuya_value then
    log.warn("Unsupported fan direction: " .. tostring(mode))
    return
  end

  log.info(string.format("--> Setting Fan Direction [%s] on [%s] (DP 63)", mode, device.label))

  local payload = { ["63"] = tuya_value }
  if not tuya.set_dps(parent, payload) then return end

  tuya.emit_direction(device, mode)
end

return handlers
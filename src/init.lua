-- src/init.lua
local Driver = require("st.driver")
local capabilities = require("st.capabilities")
local handlers = require("command_handlers")
local tuya = require("tuya_protocol")
local log = require("log")

local PARENT_DNI = "tuya_parent_controller"

local function discovery_handler(driver, _, should_continue)
  log.info("--> LAN Discovery triggered by SmartThings App scan.")
  for _, dev in ipairs(driver:get_devices()) do
    if dev.parent_assigned_child_key == nil then
      log.info("Parent device already exists. Skipping creation.")
      return
    end
  end

  local parent_metadata = {
    type = "LAN",
    device_network_id = PARENT_DNI,
    label = "Tuya Light & Fan Controller",
    vendor_provided_label = "Tuya Light & Fan Controller",
    profile = "tuya-parent",
    manufacturer = "Tuya Custom",
    model = "WMC500-LV"
  }
  driver:try_create_device(parent_metadata)
end

-- Publishes the Forward / Reverse choices on the "Ceiling Fan Direction"
-- device (its own child device, so the existing fan device never changes).
local function publish_direction_modes(device)
  local hidden = { visibility = { displayed = false } }
  device:emit_event(capabilities.mode.supportedModes(tuya.DIRECTION_MODES, hidden))
  if capabilities.mode.supportedArguments then
    device:emit_event(capabilities.mode.supportedArguments(tuya.DIRECTION_MODES, hidden))
  end
end

local function child_spec(parent, key, profile, model, label)
  return {
    type = "EDGE_CHILD",
    parent_assigned_child_key = key,
    parent_device_id = parent.id,
    profile = profile,
    manufacturer = "Tuya Custom",
    model = model,
    label = label
  }
end

-- Creates the Direction child for setups whose light/fan children already
-- exist (i.e. installed before this feature). Guarded so overlapping
-- init/infoChanged calls don't create it twice while creation is pending.
local direction_requested = {} -- [parent id] = os.time() of the request
local function ensure_direction_child(driver, parent)
  local has_children, has_direction = false, false
  for _, child in ipairs(parent:get_child_list()) do
    if child.parent_assigned_child_key == "direction" then has_direction = true end
    has_children = true
  end
  if has_direction or not has_children then return end
  if os.time() - (direction_requested[parent.id] or 0) < 60 then return end
  direction_requested[parent.id] = os.time()
  log.info("Creating the Ceiling Fan Direction device")
  driver:try_create_device(child_spec(parent, "direction", "tuya-child-direction",
    "WMC500-FanDirection", "Ceiling Fan Direction"))
end

local function device_init(driver, device)
  if device.parent_assigned_child_key == "direction" then
    publish_direction_modes(device)
  elseif device.parent_assigned_child_key == nil then
    -- Protocol 3.5: opens the persistent session in the background; the
    -- current state is queried automatically as soon as it is up.
    -- Protocol 3.3: one-off connectivity check.
    tuya.start(device)
    ensure_direction_child(driver, device)
  end
end

local function device_removed(driver, device)
  if device.parent_assigned_child_key == nil then
    tuya.stop(device)
  end
end

local function info_changed(driver, device, event, args)
  log.info("--> Settings updated on device: " .. tostring(device.label))

  if device.parent_assigned_child_key == nil then
    local ip = device.preferences.deviceIp
    local devId = device.preferences.deviceId
    local key = device.preferences.localKey

    if ip and devId and key and #ip > 0 and #devId > 0 and #key > 0 then
      local child_list = device:get_child_list()
      if #child_list == 0 then
        log.info("Tuya credentials detected! Spawning child endpoints...")
        driver:try_create_device(child_spec(device, "light", "tuya-child-light", "WMC500-Light", "Ceiling Light"))
        driver:try_create_device(child_spec(device, "fan", "tuya-child-fan", "WMC500-Fan", "Ceiling Fan"))
        direction_requested[device.id] = os.time()
        driver:try_create_device(child_spec(device, "direction", "tuya-child-direction",
          "WMC500-FanDirection", "Ceiling Fan Direction"))
      else
        ensure_direction_child(driver, device)
      end
      -- (Re)starts the session only if IP / ID / key / protocol changed,
      -- then pulls the real current state.
      tuya.start(device)
      tuya.request_status(device)
    else
      log.warn("Parent settings incomplete. Check Device IP, ID, and Key.")
    end
  end
end

local tuya_driver = Driver("Tuya_Light_Fan_Smartthing", {
  discovery = discovery_handler,
  lifecycle_handlers = {
    init = device_init,
    infoChanged = info_changed,
    removed = device_removed
  },
  capability_handlers = {
    [capabilities.switch.ID] = {
      [capabilities.switch.commands.on.NAME] = handlers.handle_switch_on,
      [capabilities.switch.commands.off.NAME] = handlers.handle_switch_off,
    },
    [capabilities.switchLevel.ID] = {
      [capabilities.switchLevel.commands.setLevel.NAME] = handlers.handle_light_level,
    },
    [capabilities.colorTemperature.ID] = {
      [capabilities.colorTemperature.commands.setColorTemperature.NAME] = handlers.handle_color_temp,
    },
    [capabilities.fanSpeed.ID] = {
      [capabilities.fanSpeed.commands.setFanSpeed.NAME] = handlers.handle_fan_speed,
    },
    [capabilities.mode.ID] = {
      [capabilities.mode.commands.setMode.NAME] = handlers.handle_fan_direction,
    },
    [capabilities.refresh.ID] = {
      [capabilities.refresh.commands.refresh.NAME] = handlers.handle_refresh,
    }
  }
})

tuya_driver:run()
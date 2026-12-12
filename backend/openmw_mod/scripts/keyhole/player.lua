-- Keyhole — OpenMW Lua player milestone watcher
-- Emits deterministic semantic milestones prefixed with `KEYHOLE_EVENT `
-- to OpenMW's stdout/log stream. Ignores noisy movement/camera/wilderness jitter.

local self = require('openmw.self')
local types = require('openmw.types')
local core = require('openmw.core')
local okUI, I = pcall(require, 'openmw.interfaces')

local Actor = types.Actor
local Potion = types.Potion
local Ingredient = types.Ingredient

local PREFIX = 'KEYHOLE_EVENT '

local function jsonEscape(s)
  s = tostring(s or '')
  s = s:gsub('\\', '\\\\')
       :gsub('"', '\\"')
       :gsub('\n', '\\n')
       :gsub('\r', '\\r')
       :gsub('\t', '\\t')
  return '"' .. s .. '"'
end

local function jsonEncode(val)
  local t = type(val)
  if t == 'nil' then
    return 'null'
  elseif t == 'boolean' then
    return val and 'true' or 'false'
  elseif t == 'number' then
    if val ~= val or val == math.huge or val == -math.huge then
      return '0'
    end
    if math.floor(val) == val then
      return string.format('%d', val)
    end
    return string.format('%.2f', val)
  elseif t == 'string' then
    return jsonEscape(val)
  elseif t == 'table' then
    local keys = {}
    for k, _ in pairs(val) do
      table.insert(keys, k)
    end
    table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
    local parts = {}
    for _, k in ipairs(keys) do
      table.insert(parts, jsonEscape(tostring(k)) .. ':' .. jsonEncode(val[k]))
    end
    return '{' .. table.concat(parts, ',') .. '}'
  end
  return 'null'
end

local function emit(payload)
  print(PREFIX .. jsonEncode(payload))
end

local function emitMilestone(kind, key, label, meta)
  local msg = {
    type = 'milestone',
    kind = kind,
    key = tostring(key or ''):lower(),
    label = tostring(label or key or kind),
  }
  if meta and next(meta) ~= nil then
    msg.meta = meta
  end
  emit(msg)
end

-- State snapshots
local readyEmitted = false
local lastFramePollReal = -10.0
local lastCellKey = ''
local lastNamedExterior = ''
local lastMagicka = nil
local lastCastSimTime = -10.0
local lastCastSpellId = ''
local lastBarterSeenReal = -10.0
local prevInventory = nil
local prevGold = 0
local prevEquipment = nil
local knownActiveSpells = {}

local function currentCellName()
  local cell = self.cell
  if not cell then return '' end
  if cell.name and cell.name ~= '' then
    return cell.name
  end
  return ''
end

local function currentUiMode()
  if okUI and I and I.UI and I.UI.getMode then
    local ok, mode = pcall(I.UI.getMode)
    if ok and mode then
      return tostring(mode)
    end
  end
  return ''
end

local function snapshotInventory()
  local inv = Actor.inventory(self)
  local counts = {}
  local names = {}
  local typesMap = {}
  local gold = 0
  if not inv then return counts, names, typesMap, gold end
  for _, item in ipairs(inv:getAll()) do
    local rid = tostring(item.recordId or ''):lower()
    local cnt = tonumber(item.count) or 1
    if rid == 'gold_001' then
      gold = gold + cnt
    elseif rid ~= '' then
      counts[rid] = (counts[rid] or 0) + cnt
      if not names[rid] then
        local rec = item.type and item.type.record and item.type.record(item)
        names[rid] = (rec and rec.name and rec.name ~= '') and rec.name or rid
        typesMap[rid] = item.type
      end
    end
  end
  return counts, names, typesMap, gold
end

local function snapshotEquipment()
  local eq = {}
  local ok, raw = pcall(Actor.getEquipment, self)
  if ok and type(raw) == 'table' then
    for slot, item in pairs(raw) do
      if item and item.recordId then
        eq[slot] = tostring(item.recordId):lower()
      end
    end
  end
  return eq
end

local function snapshotActiveSpells()
  local seen = {}
  local ok, active = pcall(Actor.activeSpells, self)
  if ok and active then
    for _, sp in pairs(active) do
      if sp and sp.id then
        seen[tostring(sp.id):lower()] = tostring(sp.name or sp.id)
      end
    end
  end
  return seen
end

local function initializeSnapshots()
  local cell = self.cell
  if cell then
    if not cell.isExterior and cell.name and cell.name ~= '' then
      lastCellKey = cell.name:lower()
    elseif cell.isExterior and cell.name and cell.name ~= '' then
      lastNamedExterior = cell.name:lower()
    end
  end
  local okM, mag = pcall(function() return Actor.stats.dynamic.magicka(self).current end)
  if okM and mag then
    lastMagicka = mag
  end
  prevInventory, _, _, prevGold = snapshotInventory()
  prevEquipment = snapshotEquipment()
  knownActiveSpells = snapshotActiveSpells()
end

local function checkCellTransition()
  local cell = self.cell
  if not cell then return end
  if not cell.isExterior then
    local name = cell.name or ''
    local key = name:lower()
    if key ~= '' and key ~= lastCellKey then
      lastCellKey = key
      emitMilestone('interior_enter', key, 'Enter ' .. name)
    end
  else
    lastCellKey = ''
    local name = cell.name or ''
    local key = name:lower()
    if key ~= '' and key ~= lastNamedExterior then
      lastNamedExterior = key
      emitMilestone('region_enter', key, 'Arrive in ' .. name)
    end
  end
end

local function checkSpellCast()
  local simNow = core.getSimulationTime()
  local okM, mag = pcall(function() return Actor.stats.dynamic.magicka(self).current end)
  if not okM or not mag then return end

  local castDetected = false
  local spellId = ''
  local spellName = ''

  if lastMagicka ~= nil and (lastMagicka - mag) >= 1.0 then
    local okSel, sel = pcall(Actor.getSelectedSpell, self)
    if okSel and sel and sel.id then
      spellId = tostring(sel.id):lower()
      spellName = tostring(sel.name or sel.id)
      castDetected = true
    end
  end
  lastMagicka = mag

  local activeNow = snapshotActiveSpells()
  if not castDetected then
    for id, name in pairs(activeNow) do
      if not knownActiveSpells[id] then
        local okSel, sel = pcall(Actor.getSelectedSpell, self)
        if okSel and sel and tostring(sel.id):lower() == id then
          if not (id == lastCastSpellId and (simNow - lastCastSimTime) < 2.0) then
            spellId = id
            spellName = name
            castDetected = true
          end
          break
        end
      end
    end
  end
  knownActiveSpells = activeNow

  if castDetected and spellId ~= '' then
    if not (spellId == lastCastSpellId and (simNow - lastCastSimTime) < 1.5) then
      lastCastSimTime = simNow
      lastCastSpellId = spellId
      emitMilestone('spell_cast', spellId, 'Cast ' .. spellName)
    end
  end
end

-- Runs inside onFrame so barter transactions fire immediately even while menus pause onUpdate.
local function checkInventoryAndBarter(realNow)
  local uiMode = currentUiMode()
  if uiMode == 'Barter' or uiMode == 'Dialogue' then
    lastBarterSeenReal = realNow
  end
  local inBarter = (uiMode == 'Barter') or (uiMode == 'Dialogue') or ((realNow - lastBarterSeenReal) <= 2.5)

  local curInv, names, typesMap, curGold = snapshotInventory()
  if prevInventory == nil then
    prevInventory = curInv
    prevGold = curGold
    return
  end

  local goldDelta = curGold - prevGold
  local cellName = currentCellName():lower()

  local gained = {}
  local lost = {}
  for rid, cnt in pairs(curInv) do
    local diff = cnt - (prevInventory[rid] or 0)
    if diff > 0 then
      table.insert(gained, { id = rid, qty = diff, name = names[rid] or rid, itemType = typesMap[rid] })
    end
  end
  for rid, oldCnt in pairs(prevInventory) do
    local diff = oldCnt - (curInv[rid] or 0)
    if diff > 0 then
      table.insert(lost, { id = rid, qty = diff, name = names[rid] or rid, itemType = typesMap[rid] })
    end
  end

  if goldDelta < 0 and #gained > 0 then
    local paid = -goldDelta
    table.sort(gained, function(a, b) return a.id < b.id end)
    if #gained == 1 then
      local item = gained[1]
      emitMilestone(
        'barter_buy',
        item.id,
        string.format('Buy %s (%dg)', item.name, paid),
        { gold = paid, qty = item.qty, cell = cellName }
      )
    else
      -- Collapse multi-item single-click cart into one deterministic bundle milestone.
      local keyParts = {}
      local nameParts = {}
      for _, item in ipairs(gained) do
        table.insert(keyParts, string.format('%s:%d', item.id, item.qty))
        table.insert(nameParts, item.name)
      end
      emitMilestone(
        'barter_bundle',
        table.concat(keyParts, '+'),
        string.format('Buy %s (%dg)', table.concat(nameParts, ' + '), paid),
        { gold = paid, cell = cellName }
      )
    end
  elseif inBarter and goldDelta > 0 and #lost > 0 then
    table.sort(lost, function(a, b) return a.id < b.id end)
    if #lost == 1 then
      local item = lost[1]
      emitMilestone(
        'barter_sell',
        item.id,
        string.format('Sell %s (%dg)', item.name, goldDelta),
        { gold = goldDelta, qty = item.qty, cell = cellName }
      )
    else
      local keyParts = {}
      local nameParts = {}
      for _, item in ipairs(lost) do
        table.insert(keyParts, string.format('%s:%d', item.id, item.qty))
        table.insert(nameParts, item.name)
      end
      emitMilestone(
        'barter_sell',
        table.concat(keyParts, '+'),
        string.format('Sell %s (%dg)', table.concat(nameParts, ' + '), goldDelta),
        { gold = goldDelta, cell = cellName }
      )
    end
  elseif not inBarter and uiMode ~= 'Container' then
    for _, item in ipairs(lost) do
      if item.itemType == Potion or item.itemType == Ingredient then
        emitMilestone('item_consume', item.id, 'Consume ' .. item.name, { cell = cellName })
      end
    end
  end

  prevInventory = curInv
  prevGold = curGold
end

local function checkEquipment()
  local curEq = snapshotEquipment()
  if prevEquipment == nil then
    prevEquipment = curEq
    return
  end
  for slot, rid in pairs(curEq) do
    if prevEquipment[slot] ~= rid then
      emitMilestone('item_equip', rid, 'Equip ' .. rid)
    end
  end
  prevEquipment = curEq
end

return {
  engineHandlers = {
    onInit = function()
      initializeSnapshots()
    end,
    onLoad = function()
      initializeSnapshots()
    end,
    onUpdate = function(_dt)
      if not readyEmitted then
        readyEmitted = true
        initializeSnapshots()
        emit({
          type = 'game_ready',
          adapter = 'openmw',
          detail = currentCellName() ~= '' and ('Loaded in ' .. currentCellName()) or 'Morrowind save loaded',
        })
        return
      end

      checkCellTransition()
      checkSpellCast()
    end,
    onFrame = function(_dt)
      if not readyEmitted then return end
      local realNow = core.getRealTime()
      if (realNow - lastFramePollReal) < 0.1 then return end
      lastFramePollReal = realNow
      checkInventoryAndBarter(realNow)
      checkEquipment()
    end,
  },
  eventHandlers = {
    UiModeChanged = function(data)
      if data and (data.newMode == 'Barter' or data.oldMode == 'Barter' or data.newMode == 'Dialogue' or data.oldMode == 'Dialogue') then
        lastBarterSeenReal = core.getRealTime()
      end
    end,
    KeyholeActivated = function(data)
      if data and data.id and data.id ~= '' then
        emitMilestone('activate', data.id, 'Activate ' .. (data.name or data.id), { cell = currentCellName():lower() })
      end
    end,
  },
}

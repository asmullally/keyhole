-- Keyhole — OpenMW Lua global watcher (forwards notable container/activator interactions).

local types = require('openmw.types')

return {
  engineHandlers = {
    onActivate = function(object, actor)
      if not object or not actor then return end
      if actor.type ~= types.Player then return end
      if object.type == types.Door or object.type == types.NPC then return end
      local rid = tostring(object.recordId or ''):lower()
      if rid == '' then return end
      local rec = object.type and object.type.record and object.type.record(object)
      local name = (rec and rec.name and rec.name ~= '') and rec.name or rid
      actor:sendEvent('KeyholeActivated', { id = rid, name = name })
    end,
  },
}

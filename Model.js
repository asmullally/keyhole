.pragma library

// Pure JS helpers for Keyhole plugin UI safety, formatting, path resolution, and state parsing.

var MAX_TEXT_LEN = 180;

// Neutralizes markup-shaped input before passing dynamic strings into any
// Omarchy-owned component (tooltips, notifications) whose TextFormat we cannot control.
function neutralizeMarkup(raw, maxLen) {
  if (raw === null || raw === undefined) return "";
  var limit = maxLen > 0 ? maxLen : MAX_TEXT_LEN;
  var s = String(raw);
  s = s.replace(/[\u0000-\u001F\u007F]/g, " ");
  s = s.replace(/&/g, "and")
       .replace(/</g, "(")
       .replace(/>/g, ")")
       .replace(/\s+/g, " ")
       .trim();
  if (s.length > limit) {
    s = s.slice(0, limit - 1) + "\u2026";
  }
  return s;
}

// Convert a QML file:// URL (e.g. from Qt.resolvedUrl(".")) into a local filesystem path.
function fileUrlToPath(url) {
  var s = String(url || "");
  if (s.indexOf("file://") === 0) {
    s = s.slice(7);
  }
  try {
    s = decodeURIComponent(s);
  } catch (e) {}
  while (s.length > 1 && s.charAt(s.length - 1) === "/") {
    s = s.slice(0, -1);
  }
  return s;
}

function parseJsonSafe(text) {
  if (!text || typeof text !== "string") return null;
  var trimmed = text.trim();
  if (!trimmed || trimmed.charAt(0) !== "{") return null;
  try {
    var obj = JSON.parse(trimmed);
    return (obj && typeof obj === "object") ? obj : null;
  } catch (e) {
    return null;
  }
}

function sanitizeMilestones(list) {
  if (!Array.isArray(list)) return [];
  var out = [];
  var cap = Math.min(list.length, 64);
  for (var i = 0; i < cap; i++) {
    var item = list[i];
    if (!item || typeof item !== "object") continue;
    out.push({
      index: i,
      kind: neutralizeMarkup(item.kind || "custom_action", 32),
      key: neutralizeMarkup(item.key || "", 96),
      meta: (item.meta && typeof item.meta === "object") ? item.meta : {},
      label: neutralizeMarkup(item.label || item.key || "Action", 96),
      selected: item.selected !== false
    });
  }
  return out;
}

function sanitizeFolders(list) {
  if (!Array.isArray(list)) return [];
  var out = [];
  var cap = Math.min(list.length, 32);
  for (var i = 0; i < cap; i++) {
    var f = list[i];
    if (!f || typeof f !== "object" || !f.slug) continue;
    out.push({
      slug: neutralizeMarkup(f.slug, 48),
      name: neutralizeMarkup(f.name || f.slug, 40),
      mount_path: neutralizeMarkup(f.mount_path || "", 120),
      unlocked: !!f.unlocked
    });
  }
  return out;
}

function hasAnyUnlockedFolder(folders) {
  if (!Array.isArray(folders)) return false;
  for (var i = 0; i < folders.length; i++) {
    if (folders[i] && folders[i].unlocked) return true;
  }
  return false;
}

function countSelected(milestones) {
  if (!Array.isArray(milestones)) return 0;
  var n = 0;
  for (var i = 0; i < milestones.length; i++) {
    if (milestones[i] && milestones[i].selected) n++;
  }
  return n;
}

function toggleMilestoneSelection(milestones, index) {
  if (!Array.isArray(milestones)) return [];
  var next = [];
  for (var i = 0; i < milestones.length; i++) {
    var m = milestones[i];
    if (i === index) {
      next.push({
        index: m.index,
        kind: m.kind,
        key: m.key,
        meta: m.meta,
        label: m.label,
        selected: !m.selected
      });
    } else {
      next.push(m);
    }
  }
  return next;
}

function barLabel(phase, remainingSeconds, recordedSteps, strictMode, vertical) {
  // Material Design Nerd Font glyphs:
  // md-key_variant = U+F030B, md-lock = U+F033E, md-timer = U+F051B, md-record_rec = U+F044A
  var sep = vertical ? "\n" : " ";
  if (phase === "playing") {
    return "\u{F051B}" + sep + String(Math.max(0, remainingSeconds)) + "s";
  }
  if (phase === "password") {
    return "\u{F030B}" + sep + String(Math.max(0, remainingSeconds)) + "s";
  }
  if (phase === "recording") {
    return "\u{F044A}" + sep + String(Math.max(0, recordedSteps));
  }
  if (phase === "loading") {
    return "\u{F051B}";
  }
  return strictMode ? "\u{F033E}" : "\u{F030B}";
}

function findAdapterById(adapters, id) {
  if (!Array.isArray(adapters)) return null;
  for (var i = 0; i < adapters.length; i++) {
    if (adapters[i] && adapters[i].id === id) return adapters[i];
  }
  return adapters.length > 0 ? adapters[0] : null;
}

function nextAdapterId(adapters, currentId) {
  if (!Array.isArray(adapters) || adapters.length === 0) return currentId || "openmw";
  for (var i = 0; i < adapters.length; i++) {
    if (adapters[i] && adapters[i].id === currentId) {
      return adapters[(i + 1) % adapters.length].id;
    }
  }
  return adapters[0].id;
}

function nextSavePath(saves, currentPath) {
  if (!Array.isArray(saves) || saves.length === 0) return "";
  for (var i = 0; i < saves.length; i++) {
    if (saves[i] && saves[i].path === currentPath) {
      return saves[(i + 1) % saves.length].path;
    }
  }
  return saves[0].path;
}

function saveDisplayName(saves, currentPath, fallbackText) {
  if (!Array.isArray(saves) || saves.length === 0) return fallbackText;
  for (var i = 0; i < saves.length; i++) {
    if (saves[i] && saves[i].path === currentPath) {
      return neutralizeMarkup(saves[i].name || currentPath, 44);
    }
  }
  return neutralizeMarkup(saves[0].name || saves[0].path || fallbackText, 44);
}

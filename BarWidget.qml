import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Wayland
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

BarWidget {
  id: root
  moduleName: "asmullally.keyhole"
  implicitWidth: root.vertical ? root.barSize : button.implicitWidth
  implicitHeight: root.vertical ? button.implicitHeight : root.barSize

  // Resolve backend scripts relative to this plugin directory so `omarchy plugin add` works zero-config.
  readonly property string pluginDir: Model.fileUrlToPath(Qt.resolvedUrl("."))
  readonly property string homeDir: Quickshell.env("HOME")
  readonly property string cliBin: pluginDir + "/backend/keyhole"
  readonly property string setupScript: pluginDir + "/setup-privilege.sh"
  readonly property string pendingPubPath: homeDir + "/.local/share/keyhole/authorized.pub.pending"
  readonly property string pendingVaultPath: homeDir + "/.local/share/keyhole/vault.enc.pending"
  readonly property string currentUser: Quickshell.env("USER") || Quickshell.env("LOGNAME") || ""

  // Session state (avoid QML Item property collisions like `state`, `visible`, `enabled`)
  property string sessionPhase: "idle" // idle | loading | playing | password | recording | review | recovery | new-folder | confirm-strict | confirm-unencrypt | confirm-trust-adapter
  property int remainingSeconds: 30
  property int passwordWindowSeconds: 15
  property int recordedStepsCount: 0
  property int cooldownRemaining: 0

  // Synced backend status
  property bool vaultConfigured: false
  property bool privilegeInstalled: false
  property bool privilegeCompatible: true
  property bool keysAuthorized: false
  property bool gocryptfsAvailable: false
  property bool strictMode: false
  property bool fullscreenGame: false
  property bool paranoidMode: false
  property int timeLimitSeconds: 30
  property string activeAdapter: "openmw"
  property string activeSavePath: ""
  property var adapterSaves: ({})
  property var adaptersList: []
  property var foldersList: []
  property bool hasPendingKeys: false
  property bool hasPendingRotation: false

  // Popup & overlay state
  property bool popupOpen: false
  property bool passwordError: false
  property bool passwordSubmitting: false
  property string passwordStatusText: ""
  property string passwordDraft: ""
  property string reviewPass1Draft: ""
  property string reviewPass2Draft: ""

  // Record review & recovery state (supports both root and folder targets)
  property var reviewMilestones: []
  property string reviewAdapter: "openmw"
  property string reviewSavePath: ""
  property string reviewTargetKind: "root" // root | folder
  property string reviewFolderPath: ""
  property string reviewFolderName: ""
  property string reviewError: ""
  property bool reviewLocking: false
  property string recoveryKeyText: ""
  property string recoveryTargetKind: "root"
  property string recoveryFolderSlug: ""
  property bool recoveryCopied: false

  // New locked folder modal drafts
  property string newFolderPathDraft: ""
  property string newFolderNameDraft: ""
  property string newFolderError: ""

  // Pending permanent unencrypt target
  property string unencryptSlug: ""
  property string unencryptName: ""
  property string unencryptMountPath: ""

  // Pending drop-in adapter trust target
  property string trustAdapterId: ""
  property string trustAdapterName: ""
  property string trustAdapterDir: ""
  property string trustAdapterCommands: ""
  property string trustAdapterFingerprint: ""
  property string trustAdapterRawDir: ""
  property string trustAdapterRawFingerprint: ""
  property bool trustAdapterLoading: false
  property string trustAdapterNotice: ""

  readonly property bool isBusy: sessionPhase !== "idle"
  readonly property bool isActiveChallenge: sessionPhase === "loading" || sessionPhase === "playing" || sessionPhase === "password"
  readonly property var currentAdapterObj: Model.findAdapterById(adaptersList, activeAdapter)
  readonly property var currentSaves: currentAdapterObj && Array.isArray(currentAdapterObj.detected_saves) ? currentAdapterObj.detected_saves : []
  readonly property bool anyFolderUnlocked: Model.hasAnyUnlockedFolder(foldersList)

  Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function close() {
    popupOpen = false
  }

  function sendNotification(title, body) {
    var safeTitle = Model.neutralizeMarkup(title, 80)
    var safeBody = Model.neutralizeMarkup(body, 160)
    Quickshell.execDetached(["omarchy-notification-send", safeTitle, safeBody])
  }

  function refreshStatus() {
    if (!statusProc.running) statusProc.running = true
  }

  function applyStatusJson(rawText) {
    var data = Model.parseJsonSafe(rawText)
    if (!data) return
    var cfg = data.config || {}
    var v = data.vault || {}
    root.vaultConfigured = !!v.configured
    root.privilegeInstalled = !!data.privilege_installed
    root.privilegeCompatible = !!data.privilege_compatible
    root.keysAuthorized = !!data.keys_authorized
    root.gocryptfsAvailable = !!data.gocryptfs_available
    root.hasPendingRotation = !!data.has_pending_rotation
    root.hasPendingKeys = root.hasPendingRotation || (root.vaultConfigured && !root.keysAuthorized)
    root.cooldownRemaining = Number(data.cooldown_remaining || 0)
    root.timeLimitSeconds = Number(cfg.time_limit_seconds || 30)
    root.passwordWindowSeconds = Number(cfg.password_window_seconds || 15)
    root.fullscreenGame = !!cfg.fullscreen
    root.paranoidMode = !!cfg.paranoid_mode
    root.strictMode = !!cfg.strict_sudo_mode
    root.activeAdapter = String(cfg.adapter || "openmw")
    root.adapterSaves = (cfg.adapter_saves && typeof cfg.adapter_saves === "object") ? cfg.adapter_saves : ({})
    root.activeSavePath = String(root.adapterSaves[root.activeAdapter] || (root.activeAdapter === "openmw" ? (cfg.openmw_save_path || "") : ""))
    root.adaptersList = Array.isArray(data.adapters) ? data.adapters : []
    root.foldersList = Model.sanitizeFolders(data.folders)
    if (root.cooldownRemaining > 0 && !cooldownTimer.running) {
      cooldownTimer.start()
    }
  }

  function updateSetting(flagArgs) {
    if (setConfigProc.running) return
    setConfigProc.command = [root.cliBin, "set-config"].concat(flagArgs)
    setConfigProc.running = true
  }

  // Launch timed unlock directly; CLI authoritatively validates vault, keys, and cooldown (no cold-start race).
  function startUnlockChallenge(folderSlug) {
    if (root.isBusy) return
    if (root.cooldownRemaining > 0) {
      sendNotification(strings.t("notify.failedTitle"), strings.t("notify.cooldownBody").arg(Commons.I18n.formatNumber(root.cooldownRemaining)))
      return
    }
    root.popupOpen = false
    root.sessionPhase = "loading"
    root.remainingSeconds = root.timeLimitSeconds
    root.passwordError = false
    root.passwordSubmitting = false
    root.passwordStatusText = ""
    root.passwordDraft = ""
    var cmd = [root.cliBin, "unlock-session"]
    if (folderSlug && folderSlug !== "") {
      cmd.push("--folder", folderSlug)
    }
    sessionProc.command = cmd
    sessionProc.stdinEnabled = true
    sessionProc.running = true
  }

  function startRecordMode(folderPath, folderName) {
    if (root.isBusy && root.sessionPhase !== "new-folder") return
    root.popupOpen = false
    root.sessionPhase = "recording"
    root.recordedStepsCount = 0
    root.reviewMilestones = []
    root.reviewError = ""
    var args = [root.cliBin, "record-session", "--adapter", root.activeAdapter]
    if (root.currentAdapterObj && root.currentAdapterObj.requires_save && root.activeSavePath !== "") {
      args.push("--save-path", root.activeSavePath)
    }
    if (folderPath && folderPath !== "") {
      args.push("--folder-path", folderPath)
      if (folderName && folderName !== "") args.push("--folder-name", folderName)
    }
    sessionProc.command = args
    sessionProc.stdinEnabled = true
    sessionProc.running = true
  }

  function openNewFolderModal() {
    if (root.isBusy) return
    root.popupOpen = false
    root.newFolderPathDraft = ""
    root.newFolderNameDraft = ""
    root.newFolderError = ""
    root.sessionPhase = "new-folder"
  }

  function beginNewFolderRecord() {
    var trimmed = root.newFolderPathDraft.trim()
    if (!trimmed) {
      root.newFolderError = strings.t("folders.pathRequired")
      return
    }
    root.newFolderError = ""
    root.startRecordMode(trimmed, root.newFolderNameDraft.trim())
  }

  function lockFolderBySlug(slug) {
    if (folderActionProc.running) return
    folderActionProc.command = [root.cliBin, "lock-folder", slug]
    folderActionProc.running = true
  }

  function lockAllFolders() {
    if (folderActionProc.running) return
    folderActionProc.command = [root.cliBin, "lock-all"]
    folderActionProc.running = true
  }

  function requestUnencryptFolder(folderObj) {
    if (!folderObj || !folderObj.slug) return
    root.popupOpen = false
    root.unencryptSlug = String(folderObj.slug)
    root.unencryptName = String(folderObj.name || folderObj.slug)
    root.unencryptMountPath = String(folderObj.mount_path || "")
    root.sessionPhase = "confirm-unencrypt"
  }

  function confirmUnencryptFolder() {
    if (folderActionProc.running || !root.unencryptSlug) return
    const slug = root.unencryptSlug
    root.unencryptSlug = ""
    root.sessionPhase = "idle"
    folderActionProc.command = [root.cliBin, "unencrypt-folder", slug]
    folderActionProc.running = true
  }

  function requestTrustAdapter(adapterObj) {
    if (!adapterObj || !adapterObj.id || inspectAdapterProc.running || folderActionProc.running) return
    root.popupOpen = false
    root.trustAdapterId = String(adapterObj.id)
    root.trustAdapterName = Model.neutralizeMarkup(adapterObj.name || adapterObj.id, 60)
    root.trustAdapterDir = Model.neutralizeMarkup(adapterObj.source_dir || "", 140)
    root.trustAdapterCommands = Model.neutralizeMarkup(adapterObj.commands_summary || "", 160)
    root.trustAdapterFingerprint = ""
    root.trustAdapterRawDir = ""
    root.trustAdapterRawFingerprint = ""
    root.trustAdapterNotice = ""
    root.trustAdapterLoading = true
    root.sessionPhase = "confirm-trust-adapter"
    inspectAdapterProc.command = [root.cliBin, "inspect-adapter", root.trustAdapterId]
    inspectAdapterProc.running = true
  }

  function cancelTrustAdapter() {
    root.trustAdapterId = ""
    root.trustAdapterRawDir = ""
    root.trustAdapterRawFingerprint = ""
    root.trustAdapterFingerprint = ""
    root.trustAdapterNotice = ""
    root.trustAdapterLoading = false
    root.sessionPhase = "idle"
  }

  function confirmTrustAdapter() {
    if (folderActionProc.running || root.trustAdapterLoading) return
    if (!root.trustAdapterId || !root.trustAdapterRawDir || !root.trustAdapterRawFingerprint) return
    root.trustAdapterLoading = true
    root.trustAdapterNotice = ""
    folderActionProc.command = [
      root.cliBin,
      "trust-adapter",
      root.trustAdapterId,
      "--expected-path",
      root.trustAdapterRawDir,
      "--expected-fingerprint",
      root.trustAdapterRawFingerprint
    ]
    folderActionProc.running = true
  }

  function revokeAdapterTrust(adapterId) {
    if (folderActionProc.running || !adapterId) return
    folderActionProc.command = [root.cliBin, "untrust-adapter", String(adapterId)]
    folderActionProc.running = true
  }

  function sendSessionCommand(obj) {
    if (!sessionProc.running) return
    sessionProc.write(JSON.stringify(obj) + "\n")
  }

  function stopRecording() {
    if (root.sessionPhase === "recording") {
      sendSessionCommand({ cmd: "stop" })
    }
  }

  function abortSession() {
    if (sessionProc.running) {
      sendSessionCommand({ cmd: "abort" })
    }
    root.sessionPhase = "idle"
    root.passwordSubmitting = false
    root.passwordError = false
    root.passwordDraft = ""
  }

  function manualTriggerKeyhole() {
    if (root.sessionPhase === "playing") {
      sendSessionCommand({ cmd: "manual_trigger" })
    } else if (root.sessionPhase === "recording") {
      stopRecording()
    }
  }

  function submitPassphrase() {
    if (root.sessionPhase !== "password" || root.passwordSubmitting) return
    var pass = root.passwordDraft
    if (!pass) return
    root.passwordSubmitting = true
    root.passwordError = false
    root.passwordDraft = ""
    sendSessionCommand({ cmd: "passphrase", value: pass })
  }

  function submitLockVault() {
    if (root.reviewLocking) return
    var selectedCount = Model.countSelected(root.reviewMilestones)
    if (selectedCount <= 0) {
      root.reviewError = strings.t("review.noSteps")
      return
    }
    var p1 = root.reviewPass1Draft
    var p2 = root.reviewPass2Draft
    if (p1.length < 4) {
      root.reviewError = strings.t("review.tooShort")
      return
    }
    if (p1 !== p2) {
      root.reviewError = strings.t("review.mismatch")
      return
    }
    root.reviewError = ""
    root.reviewLocking = true
    var payload = JSON.stringify({
      target_kind: root.reviewTargetKind,
      folder_path: root.reviewFolderPath,
      folder_name: root.reviewFolderName,
      adapter: root.reviewAdapter,
      save_path: root.reviewSavePath,
      paranoid_mode: root.paranoidMode,
      passphrase: p1,
      milestones: root.reviewMilestones
    })
    root.reviewPass1Draft = ""
    root.reviewPass2Draft = ""
    lockVaultProc.payloadToSend = payload
    lockVaultProc.command = [root.cliBin, "lock-vault"]
    lockVaultProc.stdinEnabled = true
    lockVaultProc.running = true
  }

  function runPrivilegeAction(subArgs, reasonText) {
    if (privProc.running) return
    if (!root.currentUser) {
      sendNotification(strings.t("title"), "Cannot determine current username from environment.")
      return
    }
    var fullCmd = [root.setupScript].concat(subArgs)
    Quickshell.execDetached(["omarchy-shell", "-q", "omarchy.polkit", "expect", fullCmd.join(" "), reasonText])
    privProc.command = ["pkexec"].concat(fullCmd)
    privProc.running = true
  }

  function authorizePendingKeys() {
    root.popupOpen = false
    if (root.sessionPhase === "recovery") {
      root.recoveryKeyText = ""
      root.sessionPhase = "idle"
    }
    var subArgs
    if (root.privilegeInstalled && root.hasPendingRotation) {
      subArgs = ["update-keys", "--user", root.currentUser, "--pub", root.pendingPubPath, "--pending-vault", root.pendingVaultPath]
    } else if (root.privilegeInstalled && !root.hasPendingKeys && root.keysAuthorized && !root.privilegeCompatible) {
      subArgs = ["update-keys", "--user", root.currentUser]
    } else if (root.privilegeInstalled) {
      subArgs = ["update-keys", "--user", root.currentUser, "--pub", root.pendingPubPath]
    } else {
      subArgs = ["install", "--user", root.currentUser, "--pub", root.pendingPubPath]
    }
    runPrivilegeAction(subArgs, "Keyhole needs to install or upgrade the root verifier and recovery keys")
  }

  function requestToggleStrictMode() {
    root.popupOpen = false
    if (!root.strictMode) {
      // Show explicit lockout-safety warning before disabling normal sudo.
      root.sessionPhase = "confirm-strict"
      return
    }
    applyStrictMode(false)
  }

  function applyStrictMode(enableStrict) {
    root.sessionPhase = "idle"
    var flag = enableStrict ? "--enable" : "--disable"
    var reason = enableStrict
      ? "Keyhole is enabling Strict Mode (disabling normal password sudo)"
      : "Keyhole is disabling Strict Mode (restoring normal sudo)"
    privProc.afterStrictValue = enableStrict ? "true" : "false"
    runPrivilegeAction(["strict", "--user", root.currentUser, flag], reason)
  }

  function handleSessionEvent(rawLine) {
    var evt = Model.parseJsonSafe(rawLine)
    if (!evt) return
    var t = String(evt.type || "")

    if (t === "game_ready") {
      if (root.sessionPhase === "loading") {
        root.sessionPhase = "playing"
        root.remainingSeconds = Number(evt.remaining_seconds || root.timeLimitSeconds)
      }
    } else if (t === "timer_tick") {
      root.remainingSeconds = Number(evt.remaining_seconds || 0)
    } else if (t === "milestone") {
      root.recordedStepsCount = Number(evt.count || (root.recordedStepsCount + 1))
    } else if (t === "keyhole_matched") {
      root.sessionPhase = "password"
      root.remainingSeconds = Number(evt.password_window || root.passwordWindowSeconds)
      root.passwordError = false
      root.passwordSubmitting = false
      root.passwordDraft = ""
    } else if (t === "record_review") {
      root.reviewAdapter = String(evt.adapter || root.activeAdapter)
      root.reviewSavePath = String(evt.save_path || "")
      root.reviewTargetKind = String(evt.target_kind || "root")
      root.reviewFolderPath = String(evt.folder_path || "")
      root.reviewFolderName = String(evt.folder_name || "")
      root.reviewMilestones = Model.sanitizeMilestones(evt.milestones)
      root.reviewError = ""
      root.reviewLocking = false
      root.reviewPass1Draft = ""
      root.reviewPass2Draft = ""
      root.sessionPhase = "review"
    } else if (t === "unlocked") {
      root.sessionPhase = "idle"
      root.passwordSubmitting = false
      root.cooldownRemaining = 0
      const okMsg = Model.neutralizeMarkup(evt.message || strings.t("notify.unlockedBody"), 140)
      sendNotification(strings.t("notify.unlockedTitle"), okMsg)
      refreshStatus()
    } else if (t === "failed") {
      const reason = Model.neutralizeMarkup(evt.reason || "Challenge failed", 120)
      const cd = Number(evt.cooldown_seconds || 0)
      root.cooldownRemaining = cd
      if (cd > 0) cooldownTimer.start()
      if (root.sessionPhase === "password") {
        root.passwordSubmitting = false
        root.passwordError = true
        root.passwordStatusText = reason
        errorResetTimer.restart()
      } else {
        root.sessionPhase = "idle"
      }
      sendNotification(strings.t("notify.failedTitle"), reason + (cd > 0 ? " (" + cd + "s cooldown)" : ""))
    } else if (t === "cooldown_active") {
      root.cooldownRemaining = Number(evt.remaining_seconds || 5)
      cooldownTimer.start()
      root.sessionPhase = "idle"
      sendNotification(strings.t("notify.failedTitle"), strings.t("notify.cooldownBody").arg(Commons.I18n.formatNumber(root.cooldownRemaining)))
    } else if (t === "aborted" || t === "session_ended") {
      root.sessionPhase = "idle"
    } else if (t === "error") {
      const errMsg = Model.neutralizeMarkup(evt.message || "Unexpected error", 140)
      root.sessionPhase = "idle"
      sendNotification(strings.t("notify.failedTitle"), errMsg)
    }
  }

  // ---- Shell IPC for Hyprland keybindings (`SUPER + SHIFT + K`) ----
  ShellIpc {
    target: "asmullally.keyhole"
    function start(): string {
      if (root.sessionPhase === "idle") {
        root.startUnlockChallenge("")
        return "starting"
      }
      if (root.sessionPhase === "playing" || root.sessionPhase === "recording") {
        root.manualTriggerKeyhole()
        return "triggered"
      }
      return root.sessionPhase
    }
    function unlockFolder(slug: string): string {
      if (root.sessionPhase === "idle") {
        root.startUnlockChallenge(slug)
        return "starting"
      }
      return root.sessionPhase
    }
    function lockAll(): string {
      root.lockAllFolders()
      return "ok"
    }
    function trigger(): string {
      root.manualTriggerKeyhole()
      return "ok"
    }
    function record(): string {
      root.startRecordMode("", "")
      return "recording"
    }
    function togglePopup(): string {
      root.popupOpen = !root.popupOpen
      if (root.popupOpen) root.refreshStatus()
      return root.popupOpen ? "open" : "closed"
    }
    function status(): string {
      return root.sessionPhase
    }
  }

  // ---- Background processes (started strictly on demand, never polling while idle) ----
  Process {
    id: statusProc
    command: [root.cliBin, "status"]
    stdout: StdioCollector {
      id: statusOut
      waitForEnd: true
      onStreamFinished: root.applyStatusJson(String(text || ""))
    }
  }

  Process {
    id: setConfigProc
    stdout: StdioCollector { waitForEnd: true }
    onExited: root.refreshStatus()
  }

  Process {
    id: inspectAdapterProc
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.trustAdapterLoading = false
        const res = Model.parseJsonSafe(String(text || ""))
        if (root.sessionPhase !== "confirm-trust-adapter") return
        if (res && res.id && String(res.id) !== root.trustAdapterId) return
        if (res && res.ok && res.source_dir && res.fingerprint) {
          root.trustAdapterName = Model.neutralizeMarkup(res.name || root.trustAdapterId, 60)
          root.trustAdapterDir = Model.neutralizeMarkup(String(res.source_dir), 140)
          root.trustAdapterCommands = Model.neutralizeMarkup(String(res.commands_summary || ""), 160)
          root.trustAdapterFingerprint = Model.neutralizeMarkup(String(res.fingerprint), 80)
          root.trustAdapterRawDir = String(res.source_dir)
          root.trustAdapterRawFingerprint = String(res.fingerprint)
          root.trustAdapterNotice = ""
        } else {
          root.trustAdapterRawDir = ""
          root.trustAdapterRawFingerprint = ""
          root.trustAdapterFingerprint = ""
          root.trustAdapterNotice = Model.neutralizeMarkup((res && res.error) || "Failed to inspect adapter.", 180)
        }
      }
    }
  }

  Process {
    id: folderActionProc
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.trustAdapterLoading = false
        const res = Model.parseJsonSafe(String(text || ""))
        if (res && res.changed) {
          root.sessionPhase = "confirm-trust-adapter"
          if (res.name) root.trustAdapterName = Model.neutralizeMarkup(String(res.name), 60)
          if (res.source_dir && res.fingerprint) {
            root.trustAdapterDir = Model.neutralizeMarkup(String(res.source_dir), 140)
            root.trustAdapterCommands = Model.neutralizeMarkup(String(res.commands_summary || ""), 160)
            root.trustAdapterFingerprint = Model.neutralizeMarkup(String(res.fingerprint), 80)
            root.trustAdapterRawDir = String(res.source_dir)
            root.trustAdapterRawFingerprint = String(res.fingerprint)
          } else {
            root.trustAdapterRawDir = ""
            root.trustAdapterRawFingerprint = ""
            root.trustAdapterFingerprint = ""
          }
          root.trustAdapterNotice = Model.neutralizeMarkup(String(res.error || "Adapter changed before approval — review and confirm again."), 180)
          root.refreshStatus()
          return
        }
        if (res && res.ok) {
          if (root.sessionPhase === "confirm-trust-adapter") {
            root.cancelTrustAdapter()
          }
          const msg = res.message ? String(res.message) : "Folders sealed."
          sendNotification(strings.t("title"), msg)
        } else if (res && res.error) {
          if (root.sessionPhase === "confirm-trust-adapter") {
            root.trustAdapterRawDir = ""
            root.trustAdapterRawFingerprint = ""
            root.trustAdapterNotice = Model.neutralizeMarkup(String(res.error), 180)
          } else {
            sendNotification(strings.t("title"), String(res.error))
          }
        }
        root.refreshStatus()
      }
    }
  }

  Process {
    id: sessionProc
    stdinEnabled: true
    stdout: SplitParser {
      onRead: function(line) { root.handleSessionEvent(String(line)) }
    }
    onExited: {
      if (root.sessionPhase === "loading" || root.sessionPhase === "playing" || root.sessionPhase === "recording") {
        root.sessionPhase = "idle"
      }
    }
  }

  Process {
    id: lockVaultProc
    property string payloadToSend: ""
    stdinEnabled: true
    stdout: StdioCollector {
      id: lockVaultOut
      waitForEnd: true
      onStreamFinished: {
        root.reviewLocking = false
        var res = Model.parseJsonSafe(String(text || ""))
        if (res && res.ok) {
          root.recoveryKeyText = String(res.recovery_key || "")
          root.recoveryTargetKind = String(res.target_kind || "root")
          root.recoveryFolderSlug = String(res.slug || "")
          root.recoveryCopied = false
          if (root.recoveryTargetKind === "root") {
            root.hasPendingRotation = !!res.staged_rotation
            root.hasPendingKeys = true
            if (!res.staged_rotation) {
              root.keysAuthorized = false
            }
            root.vaultConfigured = true
          }
          root.sessionPhase = "recovery"
          root.refreshStatus()
        } else {
          root.reviewError = Model.neutralizeMarkup((res && res.error) || "Failed to encrypt vault", 120)
        }
      }
    }
    onStarted: {
      write(payloadToSend)
      payloadToSend = ""
      stdinEnabled = false
    }
  }

  Process {
    id: privProc
    property string afterStrictValue: ""
    stdout: StdioCollector { id: privOut; waitForEnd: true }
    stderr: StdioCollector { id: privErr; waitForEnd: true }
    onExited: function(exitCode) {
      if (exitCode === 0) {
        root.hasPendingKeys = false
        root.keysAuthorized = true
        if (afterStrictValue !== "") {
          const v = afterStrictValue
          afterStrictValue = ""
          root.updateSetting(["--strict-sudo", v])
          sendNotification(strings.t("title"), v === "true" ? strings.t("status.strict") : strings.t("status.standard"))
        } else {
          root.refreshStatus()
          sendNotification(strings.t("title"), "Root helper keys updated successfully.")
        }
      } else {
        afterStrictValue = ""
        const errText = Model.neutralizeMarkup(String(privErr.text || "").trim() || ("Authorization failed (exit " + exitCode + ")"), 140)
        sendNotification(strings.t("title"), errText)
        root.refreshStatus()
      }
    }
  }

  // Pass recovery key to wl-copy via stdin, never argv.
  Process {
    id: copyKeyProc
    property string secretToCopy: ""
    command: ["wl-copy"]
    stdinEnabled: true
    onStarted: {
      write(secretToCopy)
      secretToCopy = ""
      stdinEnabled = false
    }
  }

  Timer {
    id: cooldownTimer
    interval: 1000
    repeat: true
    running: false
    onTriggered: {
      if (root.cooldownRemaining > 1) {
        root.cooldownRemaining--
      } else {
        root.cooldownRemaining = 0
        cooldownTimer.stop()
      }
    }
  }

  Timer {
    id: errorResetTimer
    interval: 1200
    repeat: false
    onTriggered: {
      root.passwordError = false
      root.sessionPhase = "idle"
    }
  }

  Component.onCompleted: refreshStatus()

  // ---- Bar Button (supports both horizontal and vertical Omarchy bars) ----
  WidgetButton {
    id: button
    bar: root.bar
    width: root.vertical ? root.barSize : implicitWidth
    height: root.vertical ? implicitHeight : root.barSize
    x: root.vertical ? 0 : (root.fixedEdge === "end" ? root.width - width : (root.fixedEdge === "start" ? 0 : Math.round((root.width - width) / 2)))
    y: root.vertical ? (root.fixedEdge === "end" ? root.height - height : (root.fixedEdge === "start" ? 0 : Math.round((root.height - height) / 2))) : 0
    active: root.isActiveChallenge || root.sessionPhase === "recording"
    text: Model.barLabel(root.sessionPhase, root.remainingSeconds, root.recordedStepsCount, root.strictMode, root.vertical)
    tooltipText: {
      if (root.sessionPhase === "playing")
        return Model.neutralizeMarkup(strings.t("tooltip.playing").arg(Commons.I18n.formatNumber(root.remainingSeconds)))
      if (root.sessionPhase === "recording")
        return Model.neutralizeMarkup(strings.t("tooltip.recording").arg(Commons.I18n.formatNumber(root.recordedStepsCount)))
      if (root.sessionPhase === "password")
        return Model.neutralizeMarkup(strings.t("tooltip.password").arg(Commons.I18n.formatNumber(root.remainingSeconds)))
      if (root.cooldownRemaining > 0)
        return Model.neutralizeMarkup(strings.t("tooltip.cooldown").arg(Commons.I18n.formatNumber(root.cooldownRemaining)))
      return Model.neutralizeMarkup(root.strictMode ? strings.t("tooltip.strict") : strings.t("tooltip.idle"))
    }
    onPressed: function(mouseButton) {
      if (root.sessionPhase === "recording") {
        root.stopRecording()
        return
      }
      if (mouseButton === Qt.RightButton) {
        root.startUnlockChallenge("")
      } else {
        root.popupOpen = !root.popupOpen
        if (root.popupOpen) root.refreshStatus()
      }
    }
  }

  // ---- Bar PopupCard ----
  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(324))
    contentHeight: popup.fittedContentHeight(popupCol.implicitHeight)

    Column {
      id: popupCol
      width: parent.width
      spacing: Style.space(8)

      // Header row
      Row {
        width: parent.width
        spacing: Style.space(8)

        Text {
          textFormat: Text.PlainText
          text: strings.t("title")
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.subtitle
          font.bold: true
          width: parent.width - statusBadge.implicitWidth - Style.space(8)
          elide: Text.ElideRight
        }

        Text {
          id: statusBadge
          textFormat: Text.PlainText
          anchors.verticalCenter: parent.verticalCenter
          text: {
            if (root.cooldownRemaining > 0) return strings.t("status.cooldown").arg(Commons.I18n.formatNumber(root.cooldownRemaining))
            if (root.sessionPhase === "playing") return strings.t("status.playing").arg(Commons.I18n.formatNumber(root.remainingSeconds))
            if (root.sessionPhase === "recording") return strings.t("status.recording").arg(Commons.I18n.formatNumber(root.recordedStepsCount))
            return root.vaultConfigured ? strings.t("status.ready") : strings.t("status.unconfigured")
          }
          color: (root.cooldownRemaining > 0 || !root.vaultConfigured) ? Commons.Color.accent : Commons.Color.popups.text
          opacity: 0.85
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }
      }

      Rectangle { width: parent.width; height: 1; color: Util.alpha(Commons.Color.popups.text, 0.14) }

      // Primary action: Unlock Superuser Shell
      Rectangle {
        width: parent.width
        height: Style.space(34)
        radius: Style.cornerRadius
        color: unlockMouse.containsMouse && root.vaultConfigured && !root.isBusy && root.cooldownRemaining === 0
          ? Commons.Color.accent
          : Util.alpha(Commons.Color.accent, (root.vaultConfigured && !root.isBusy && root.cooldownRemaining === 0) ? 0.85 : 0.25)

        Text {
          textFormat: Text.PlainText
          anchors.centerIn: parent
          text: root.sessionPhase === "playing" ? strings.t("action.manualTrigger") : strings.t("action.unlock")
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.body
          font.bold: true
        }

        MouseArea {
          id: unlockMouse
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: {
            if (root.sessionPhase === "playing") root.manualTriggerKeyhole()
            else root.startUnlockChallenge("")
          }
        }
      }

      // Secondary action: Record Root Keyhole / Stop Recording
      Rectangle {
        width: parent.width
        height: Style.space(30)
        radius: Style.cornerRadius
        color: recordMouse.containsMouse
          ? Util.alpha(Commons.Color.popups.text, 0.16)
          : Util.alpha(Commons.Color.popups.text, 0.08)

        Text {
          textFormat: Text.PlainText
          anchors.centerIn: parent
          text: root.sessionPhase === "recording" ? strings.t("action.stopRecord") : strings.t("action.record")
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        MouseArea {
          id: recordMouse
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: {
            if (root.sessionPhase === "recording") root.stopRecording()
            else root.startRecordMode("", "")
          }
        }
      }

      // Authorize / upgrade root helper & keys button (shown if helper missing, outdated, or keys out of sync)
      Rectangle {
        visible: root.vaultConfigured && (!root.privilegeInstalled || !root.privilegeCompatible || !root.keysAuthorized || root.hasPendingKeys)
        width: parent.width
        height: Style.space(30)
        radius: Style.cornerRadius
        color: authKeyMouse.containsMouse
          ? Util.alpha(Commons.Color.accent, 0.42)
          : Util.alpha(Commons.Color.accent, 0.24)

        Text {
          textFormat: Text.PlainText
          anchors.centerIn: parent
          text: strings.t("action.installKeys")
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          font.bold: true
        }

        MouseArea {
          id: authKeyMouse
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: root.authorizePendingKeys()
        }
      }

      Rectangle { width: parent.width; height: 1; color: Util.alpha(Commons.Color.popups.text, 0.14) }

      // ---- Encrypted Folders Section (100% userspace gocryptfs) ----
      Row {
        width: parent.width
        spacing: Style.space(6)
        Text {
          textFormat: Text.PlainText
          text: strings.t("section.folders")
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          font.bold: true
          anchors.verticalCenter: parent.verticalCenter
          width: parent.width - newFolderBtn.width - Style.space(6)
        }
        Rectangle {
          id: newFolderBtn
          width: newFolderLbl.implicitWidth + Style.space(14)
          height: Style.space(22)
          radius: Style.cornerRadius
          color: newFolderMouse.containsMouse && root.gocryptfsAvailable
            ? Util.alpha(Commons.Color.accent, 0.45)
            : Util.alpha(Commons.Color.popups.text, 0.1)
          Text {
            id: newFolderLbl
            textFormat: Text.PlainText
            anchors.centerIn: parent
            text: strings.t("action.newFolder")
            color: Commons.Color.popups.text
            opacity: root.gocryptfsAvailable ? 1.0 : 0.45
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
          MouseArea {
            id: newFolderMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: root.gocryptfsAvailable ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: if (root.gocryptfsAvailable) root.openNewFolderModal()
          }
        }
      }

      Text {
        visible: !root.gocryptfsAvailable || root.foldersList.length === 0
        textFormat: Text.PlainText
        text: !root.gocryptfsAvailable ? strings.t("folders.missingGocryptfs") : strings.t("folders.empty")
        color: Commons.Color.popups.text
        opacity: 0.55
        font.family: Style.font.family
        font.pixelSize: Style.font.bodySmall
      }

      Repeater {
        model: root.foldersList
        delegate: Rectangle {
          width: popupCol.width
          height: Style.space(28)
          radius: Style.cornerRadius
          color: Util.alpha(Commons.Color.popups.text, modelData.unlocked ? 0.12 : 0.06)

          Row {
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(4)
            spacing: Style.space(6)

            Text {
              textFormat: Text.PlainText
              anchors.verticalCenter: parent.verticalCenter
              text: modelData.unlocked ? "\u{F033F}" : "\u{F033E}"
              color: modelData.unlocked ? Commons.Color.accent : Commons.Color.popups.text
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }

            Text {
              textFormat: Text.PlainText
              anchors.verticalCenter: parent.verticalCenter
              width: parent.width - folderActBtn.width - (folderUnencryptBtn.visible ? folderUnencryptBtn.width + Style.space(4) : 0) - Style.space(28)
              elide: Text.ElideRight
              text: modelData.name
              color: Commons.Color.popups.text
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }

            Rectangle {
              id: folderUnencryptBtn
              visible: modelData.unlocked
              width: Style.space(70)
              height: Style.space(22)
              anchors.verticalCenter: parent.verticalCenter
              radius: Style.cornerRadius
              color: Util.alpha(Commons.Color.polkit.borderError, 0.35)
              Text {
                textFormat: Text.PlainText
                anchors.centerIn: parent
                text: strings.t("action.unencryptFolder")
                color: Commons.Color.popups.text
                font.family: Style.font.family
                font.pixelSize: Style.font.bodySmall
              }
              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: root.requestUnencryptFolder(modelData)
              }
            }

            Rectangle {
              id: folderActBtn
              width: Style.space(52)
              height: Style.space(22)
              anchors.verticalCenter: parent.verticalCenter
              radius: Style.cornerRadius
              color: modelData.unlocked
                ? Util.alpha(Commons.Color.popups.text, 0.16)
                : Util.alpha(Commons.Color.accent, 0.55)
              Text {
                textFormat: Text.PlainText
                anchors.centerIn: parent
                text: modelData.unlocked ? strings.t("action.lockFolder") : strings.t("action.unlockFolder")
                color: Commons.Color.popups.text
                font.family: Style.font.family
                font.pixelSize: Style.font.bodySmall
              }
              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: {
                  if (modelData.unlocked) root.lockFolderBySlug(modelData.slug)
                  else root.startUnlockChallenge(modelData.slug)
                }
              }
            }
          }
        }
      }

      Rectangle {
        visible: root.anyFolderUnlocked
        width: parent.width
        height: Style.space(26)
        radius: Style.cornerRadius
        color: Util.alpha(Commons.Color.popups.text, 0.1)
        Text {
          textFormat: Text.PlainText
          anchors.centerIn: parent
          text: strings.t("action.lockAllFolders")
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }
        MouseArea {
          anchors.fill: parent
          cursorShape: Qt.PointingHandCursor
          onClicked: root.lockAllFolders()
        }
      }

      Rectangle { width: parent.width; height: 1; color: Util.alpha(Commons.Color.popups.text, 0.14) }

      // Setting: Game Engine selector
      Row {
        width: parent.width
        spacing: Style.space(6)
        Text {
          textFormat: Text.PlainText
          text: strings.t("label.adapter")
          color: Commons.Color.popups.text
          opacity: 0.72
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          anchors.verticalCenter: parent.verticalCenter
          width: Style.space(96)
        }
        Rectangle {
          width: parent.width - Style.space(102)
          height: Style.space(26)
          radius: Style.cornerRadius
          color: adapterMouse.containsMouse ? Util.alpha(Commons.Color.popups.text, 0.15) : Util.alpha(Commons.Color.popups.text, 0.07)
          Text {
            textFormat: Text.PlainText
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(8)
            verticalAlignment: Text.AlignVCenter
            horizontalAlignment: Text.AlignRight
            elide: Text.ElideRight
            text: root.currentAdapterObj ? Model.neutralizeMarkup(root.currentAdapterObj.name, 36) : root.activeAdapter
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
          MouseArea {
            id: adapterMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              var nextId = Model.nextAdapterId(root.adaptersList, root.activeAdapter)
              root.activeAdapter = nextId
              root.activeSavePath = String((root.adapterSaves && root.adapterSaves[nextId]) || "")
              root.updateSetting(["--adapter", nextId])
            }
          }
        }
      }

      // Drop-in adapter explicit trust / revoke action (never auto-executes untrusted extensions)
      Rectangle {
        visible: !!(root.currentAdapterObj && root.currentAdapterObj.is_dropin)
        width: parent.width
        height: Style.space(26)
        radius: Style.cornerRadius
        color: (root.currentAdapterObj && !root.currentAdapterObj.trusted)
          ? Util.alpha(Commons.Color.accent, 0.35)
          : Util.alpha(Commons.Color.popups.text, 0.08)
        Text {
          textFormat: Text.PlainText
          anchors.centerIn: parent
          text: (root.currentAdapterObj && !root.currentAdapterObj.trusted)
            ? strings.t("action.trustAdapter")
            : strings.t("action.revokeAdapterTrust")
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          font.bold: !!(root.currentAdapterObj && !root.currentAdapterObj.trusted)
        }
        MouseArea {
          anchors.fill: parent
          cursorShape: Qt.PointingHandCursor
          onClicked: {
            if (!root.currentAdapterObj) return
            if (!root.currentAdapterObj.trusted) root.requestTrustAdapter(root.currentAdapterObj)
            else root.revokeAdapterTrust(root.currentAdapterObj.id)
          }
        }
      }

      // Setting: Save File selector (shown for any adapter requiring a save file)
      Row {
        visible: !!(root.currentAdapterObj && root.currentAdapterObj.requires_save)
        width: parent.width
        spacing: Style.space(6)
        Text {
          textFormat: Text.PlainText
          text: strings.t("label.save")
          color: Commons.Color.popups.text
          opacity: 0.72
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          anchors.verticalCenter: parent.verticalCenter
          width: Style.space(96)
        }
        Rectangle {
          width: parent.width - Style.space(102)
          height: Style.space(26)
          radius: Style.cornerRadius
          color: saveMouse.containsMouse ? Util.alpha(Commons.Color.popups.text, 0.15) : Util.alpha(Commons.Color.popups.text, 0.07)
          Text {
            textFormat: Text.PlainText
            anchors.fill: parent
            anchors.leftMargin: Style.space(8)
            anchors.rightMargin: Style.space(8)
            verticalAlignment: Text.AlignVCenter
            horizontalAlignment: Text.AlignRight
            elide: Text.ElideMiddle
            text: Model.saveDisplayName(root.currentSaves, root.activeSavePath, strings.t("label.noSaves"))
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
          MouseArea {
            id: saveMouse
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              var nextSave = Model.nextSavePath(root.currentSaves, root.activeSavePath)
              if (nextSave !== "") {
                root.activeSavePath = nextSave
                root.updateSetting(["--adapter", root.activeAdapter, "--save-path", nextSave])
              }
            }
          }
        }
      }

      // Setting: Time limit (- / 30s / +)
      Row {
        width: parent.width
        spacing: Style.space(6)
        Text {
          textFormat: Text.PlainText
          text: strings.t("label.timeLimit")
          color: Commons.Color.popups.text
          opacity: 0.72
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          anchors.verticalCenter: parent.verticalCenter
          width: parent.width - Style.space(108)
        }
        Row {
          spacing: Style.space(4)
          Rectangle {
            width: Style.space(26); height: Style.space(24); radius: Style.cornerRadius
            color: minusMouse.containsMouse ? Util.alpha(Commons.Color.popups.text, 0.18) : Util.alpha(Commons.Color.popups.text, 0.08)
            Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: "-"; color: Commons.Color.popups.text; font.family: Style.font.family; font.pixelSize: Style.font.body }
            MouseArea {
              id: minusMouse; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
              onClicked: {
                var nextT = Math.max(10, root.timeLimitSeconds - 5)
                root.timeLimitSeconds = nextT
                root.updateSetting(["--time-limit", String(nextT)])
              }
            }
          }
          Text {
            textFormat: Text.PlainText
            width: Style.space(42)
            anchors.verticalCenter: parent.verticalCenter
            horizontalAlignment: Text.AlignHCenter
            text: strings.t("label.seconds").arg(Commons.I18n.formatNumber(root.timeLimitSeconds))
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
          Rectangle {
            width: Style.space(26); height: Style.space(24); radius: Style.cornerRadius
            color: plusMouse.containsMouse ? Util.alpha(Commons.Color.popups.text, 0.18) : Util.alpha(Commons.Color.popups.text, 0.08)
            Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: "+"; color: Commons.Color.popups.text; font.family: Style.font.family; font.pixelSize: Style.font.body }
            MouseArea {
              id: plusMouse; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
              onClicked: {
                var nextT = Math.min(180, root.timeLimitSeconds + 5)
                root.timeLimitSeconds = nextT
                root.updateSetting(["--time-limit", String(nextT)])
              }
            }
          }
        }
      }

      // Setting: Fullscreen toggle
      Row {
        width: parent.width
        spacing: Style.space(6)
        Text {
          textFormat: Text.PlainText
          text: strings.t("label.fullscreen")
          color: Commons.Color.popups.text
          opacity: 0.72
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          anchors.verticalCenter: parent.verticalCenter
          width: parent.width - Style.space(64)
        }
        Rectangle {
          width: Style.space(58); height: Style.space(24); radius: Style.cornerRadius
          color: root.fullscreenGame ? Util.alpha(Commons.Color.accent, 0.45) : Util.alpha(Commons.Color.popups.text, 0.08)
          Text {
            textFormat: Text.PlainText
            anchors.centerIn: parent
            text: root.fullscreenGame ? strings.t("label.on") : strings.t("label.off")
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
          MouseArea {
            anchors.fill: parent; cursorShape: Qt.PointingHandCursor
            onClicked: {
              root.fullscreenGame = !root.fullscreenGame
              root.updateSetting(["--fullscreen", root.fullscreenGame ? "true" : "false"])
            }
          }
        }
      }

      // Setting: Paranoid / Manual Trigger toggle
      Row {
        width: parent.width
        spacing: Style.space(6)
        Text {
          textFormat: Text.PlainText
          text: strings.t("label.paranoid")
          color: Commons.Color.popups.text
          opacity: 0.72
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          anchors.verticalCenter: parent.verticalCenter
          width: parent.width - Style.space(64)
        }
        Rectangle {
          width: Style.space(58); height: Style.space(24); radius: Style.cornerRadius
          color: root.paranoidMode ? Util.alpha(Commons.Color.accent, 0.45) : Util.alpha(Commons.Color.popups.text, 0.08)
          Text {
            textFormat: Text.PlainText
            anchors.centerIn: parent
            text: root.paranoidMode ? strings.t("label.on") : strings.t("label.off")
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
          MouseArea {
            anchors.fill: parent; cursorShape: Qt.PointingHandCursor
            onClicked: {
              root.paranoidMode = !root.paranoidMode
              root.updateSetting(["--paranoid", root.paranoidMode ? "true" : "false"])
            }
          }
        }
      }

      // Setting: Standard vs Strict sudo toggle
      Row {
        width: parent.width
        spacing: Style.space(6)
        Text {
          textFormat: Text.PlainText
          text: strings.t("label.strictMode")
          color: Commons.Color.popups.text
          opacity: 0.72
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          anchors.verticalCenter: parent.verticalCenter
          width: parent.width - Style.space(76)
        }
        Rectangle {
          width: Style.space(70); height: Style.space(24); radius: Style.cornerRadius
          color: root.strictMode ? Util.alpha(Commons.Color.accent, 0.55) : Util.alpha(Commons.Color.popups.text, 0.08)
          Text {
            textFormat: Text.PlainText
            anchors.centerIn: parent
            text: root.strictMode ? strings.t("label.on") : strings.t("label.off")
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
          MouseArea {
            anchors.fill: parent; cursorShape: Qt.PointingHandCursor
            onClicked: root.requestToggleStrictMode()
          }
        }
      }
    }
  }

  // ---- Overlay 1: Click-through Fullscreen Corner Countdown HUD (lazy-loaded) ----
  Loader {
    active: root.sessionPhase === "loading" || root.sessionPhase === "playing" || root.sessionPhase === "recording"
    sourceComponent: OverlayWindow {
      id: hudOverlay
      shown: true
      shownKeyboardFocus: WlrKeyboardFocus.None
      WlrLayershell.namespace: "asmullally-keyhole-hud"
      mask: Region {}

      BorderSurface {
        anchors.top: parent.top
        anchors.right: parent.right
        anchors.topMargin: Style.space(18)
        anchors.rightMargin: Style.space(18)
        width: hudText.implicitWidth + Style.space(26)
        height: hudText.implicitHeight + Style.space(14)
        radius: Style.cornerRadius
        color: Util.alpha(Commons.Color.background, 0.92)
        borderSpec: Border.surfaceSpec("popups", "border", Commons.Color.accent, Math.max(1, Style.space(2)))

        Text {
          id: hudText
          textFormat: Text.PlainText
          anchors.centerIn: parent
          text: {
            if (root.sessionPhase === "playing")
              return strings.t("hud.playing").arg(Commons.I18n.formatNumber(root.remainingSeconds))
            if (root.sessionPhase === "recording")
              return strings.t("hud.recording").arg(Commons.I18n.formatNumber(root.recordedStepsCount))
            return strings.t("hud.loading")
          }
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.body
          font.bold: true
        }
      }
    }
  }

  // ---- Overlay 2: Centered Password Prompt (Polkit-styled, lazy-loaded) ----
  Loader {
    active: root.sessionPhase === "password"
    sourceComponent: OverlayWindow {
      id: passwordOverlay
      shown: true
      WlrLayershell.namespace: "asmullally-keyhole-password"

      Rectangle { anchors.fill: parent; color: Commons.Color.polkit.scrim }

      BorderSurface {
        id: pwCard
        width: Math.min(Style.space(360), passwordOverlay.width - Style.gapsOut * 2)
        height: pwCol.implicitHeight + Style.spacing.panelPadding * 2
        anchors.centerIn: parent
        radius: Style.cornerRadius
        color: Commons.Color.polkit.background
        borderSpec: Border.surfaceSpec(
          "polkit",
          root.passwordError ? "border-error" : "border",
          root.passwordError ? Commons.Color.polkit.borderError : Commons.Color.polkit.border,
          Math.max(1, Style.space(2)),
          "border-alpha"
        )
        padding: Style.spacing.panelPadding

        Column {
          id: pwCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          anchors.leftMargin: pwCard.contentLeftInset
          anchors.rightMargin: pwCard.contentRightInset
          spacing: Style.space(10)

          Text {
            textFormat: Text.PlainText
            text: strings.t("password.heading")
            color: Commons.Color.polkit.text
            font.family: Style.font.menuFamily
            font.pixelSize: Style.font.subtitle
            font.bold: true
          }

          Text {
            textFormat: Text.PlainText
            text: strings.t("password.subheading").arg(Commons.I18n.formatNumber(root.remainingSeconds))
            color: Commons.Color.polkit.text
            opacity: 0.72
            font.family: Style.font.menuFamily
            font.pixelSize: Style.font.bodySmall
          }

          Rectangle {
            width: parent.width
            height: Style.space(4)
            radius: Style.space(2)
            color: Util.alpha(Commons.Color.polkit.text, 0.2)
            Rectangle {
              anchors.left: parent.left
              height: parent.height
              radius: parent.radius
              width: parent.width * Math.max(0, Math.min(1, root.remainingSeconds / Math.max(1, root.passwordWindowSeconds)))
              color: root.passwordError ? Commons.Color.polkit.borderError : Commons.Color.polkit.accent
              Behavior on width { NumberAnimation { duration: Style.duration(180); easing.type: Easing.OutCubic } }
            }
          }

          Rectangle {
            width: parent.width
            height: Math.max(Style.space(40), Style.spacing.controlHeight)
            radius: Style.cornerRadius
            color: Util.alpha(Commons.Color.polkit.text, 0.08)

            TextInput {
              id: passwordInput
              anchors.fill: parent
              anchors.leftMargin: Style.space(12)
              anchors.rightMargin: Style.space(12)
              verticalAlignment: TextInput.AlignVCenter
              echoMode: TextInput.Password
              passwordCharacter: "\u2022"
              text: root.passwordDraft
              onTextEdited: root.passwordDraft = text
              color: root.passwordError ? Commons.Color.polkit.textError : Commons.Color.polkit.text
              font.family: Style.font.menuFamily
              font.pixelSize: Style.font.body
              focus: true
              readOnly: root.passwordSubmitting || root.passwordError
              Component.onCompleted: Qt.callLater(function() { passwordInput.forceActiveFocus() })
              onAccepted: root.submitPassphrase()
              Keys.onPressed: function(event) {
                if (event.key === Qt.Key_Escape) {
                  root.abortSession()
                  event.accepted = true
                }
              }
            }

            Text {
              textFormat: Text.PlainText
              anchors.left: parent.left
              anchors.leftMargin: Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              visible: passwordInput.text.length === 0
              text: root.passwordError
                ? (root.passwordStatusText || strings.t("password.wrong"))
                : (root.passwordSubmitting ? strings.t("password.checking") : strings.t("password.placeholder"))
              color: root.passwordError ? Commons.Color.polkit.textError : Commons.Color.polkit.text
              opacity: root.passwordError ? 1.0 : 0.42
              font.family: Style.font.menuFamily
              font.pixelSize: Style.font.body
            }
          }

          Text {
            textFormat: Text.PlainText
            text: strings.t("password.cancelHint")
            color: Commons.Color.polkit.text
            opacity: 0.55
            font.family: Style.font.menuFamily
            font.pixelSize: Style.font.bodySmall
          }
        }
      }
    }
  }

  // ---- Overlay 3: Record Review, Recovery Key, New Folder, Unencrypt, Adapter Trust & Strict Mode Confirmation (lazy-loaded) ----
  Loader {
    active: root.sessionPhase === "review" || root.sessionPhase === "recovery" || root.sessionPhase === "new-folder" || root.sessionPhase === "confirm-strict" || root.sessionPhase === "confirm-unencrypt" || root.sessionPhase === "confirm-trust-adapter"
    sourceComponent: OverlayWindow {
      id: modalOverlay
      shown: true
      WlrLayershell.namespace: "asmullally-keyhole-modal"

      Rectangle { anchors.fill: parent; color: Commons.Color.menu.scrim }

      BorderSurface {
        id: modalCard
        width: Math.min(Style.space(460), modalOverlay.width - Style.gapsOut * 2)
        height: Math.min(modalBody.implicitHeight + Style.spacing.panelPadding * 2, modalOverlay.height - Style.gapsOut * 2)
        anchors.centerIn: parent
        radius: Style.cornerRadius
        color: Commons.Color.menu.background
        borderSpec: Border.surfaceSpec("menu", "border", Commons.Color.menu.border, Math.max(1, Style.space(2)))
        padding: Style.spacing.panelPadding

        Column {
          id: modalBody
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          anchors.leftMargin: modalCard.contentLeftInset
          anchors.rightMargin: modalCard.contentRightInset
          spacing: Style.space(10)

          // ---- View A: Lock New Folder Prompt ----
          Column {
            visible: root.sessionPhase === "new-folder"
            width: parent.width
            spacing: Style.space(8)

            Text {
              textFormat: Text.PlainText
              text: strings.t("folders.modalTitle")
              color: Commons.Color.menu.text
              font.family: Style.font.menuFamily
              font.pixelSize: Style.font.subtitle
              font.bold: true
            }

            Text {
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.WordWrap
              text: strings.t("folders.modalSubtitle")
              color: Commons.Color.menu.text
              opacity: 0.78
              font.family: Style.font.menuFamily
              font.pixelSize: Style.font.bodySmall
            }

            Rectangle {
              width: parent.width; height: Style.space(34); radius: Style.cornerRadius
              color: Util.alpha(Commons.Color.menu.text, 0.08)
              TextInput {
                id: folderPathInput
                anchors.fill: parent; anchors.leftMargin: Style.space(10); anchors.rightMargin: Style.space(10)
                verticalAlignment: TextInput.AlignVCenter
                text: root.newFolderPathDraft
                onTextEdited: root.newFolderPathDraft = text
                color: Commons.Color.menu.text
                font.family: Style.font.menuFamily
                font.pixelSize: Style.font.body
                Component.onCompleted: if (root.sessionPhase === "new-folder") Qt.callLater(function() { folderPathInput.forceActiveFocus() })
                onAccepted: folderNameInput.forceActiveFocus()
                Keys.onPressed: function(event) {
                  if (event.key === Qt.Key_Escape) { root.sessionPhase = "idle"; event.accepted = true }
                }
              }
              Text {
                textFormat: Text.PlainText
                anchors.left: parent.left; anchors.leftMargin: Style.space(10); anchors.verticalCenter: parent.verticalCenter
                visible: folderPathInput.text.length === 0
                text: strings.t("folders.pathPlaceholder")
                color: Commons.Color.menu.text; opacity: 0.42
                font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
              }
            }

            Rectangle {
              width: parent.width; height: Style.space(34); radius: Style.cornerRadius
              color: Util.alpha(Commons.Color.menu.text, 0.08)
              TextInput {
                id: folderNameInput
                anchors.fill: parent; anchors.leftMargin: Style.space(10); anchors.rightMargin: Style.space(10)
                verticalAlignment: TextInput.AlignVCenter
                text: root.newFolderNameDraft
                onTextEdited: root.newFolderNameDraft = text
                color: Commons.Color.menu.text
                font.family: Style.font.menuFamily
                font.pixelSize: Style.font.body
                onAccepted: root.beginNewFolderRecord()
                Keys.onPressed: function(event) {
                  if (event.key === Qt.Key_Escape) { root.sessionPhase = "idle"; event.accepted = true }
                }
              }
              Text {
                textFormat: Text.PlainText
                anchors.left: parent.left; anchors.leftMargin: Style.space(10); anchors.verticalCenter: parent.verticalCenter
                visible: folderNameInput.text.length === 0
                text: strings.t("folders.namePlaceholder")
                color: Commons.Color.menu.text; opacity: 0.42
                font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
              }
            }

            Text {
              visible: root.newFolderError !== ""
              textFormat: Text.PlainText
              text: root.newFolderError
              color: Commons.Color.polkit.textError
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
            }

            Row {
              width: parent.width; spacing: Style.space(8)
              Rectangle {
                width: (parent.width - Style.space(8)) * 0.65; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.accent, 0.85)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.startFolderRecord"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body; font.bold: true }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.beginNewFolderRecord() }
              }
              Rectangle {
                width: (parent.width - Style.space(8)) * 0.35; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.menu.text, 0.1)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.cancel"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.sessionPhase = "idle" }
              }
            }
          }

          // ---- View B: Strict Sudo Mode Lockout-Safety Confirmation ----
          Column {
            visible: root.sessionPhase === "confirm-strict"
            width: parent.width
            spacing: Style.space(10)

            Text {
              textFormat: Text.PlainText
              text: strings.t("strict.heading")
              color: Commons.Color.accent
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.subtitle; font.bold: true
            }

            Text {
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.WordWrap
              text: strings.t("strict.warning")
              color: Commons.Color.menu.text
              opacity: 0.88
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
            }

            Row {
              width: parent.width; spacing: Style.space(8)
              Rectangle {
                width: (parent.width - Style.space(8)) * 0.6; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.accent, 0.85)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.enableStrict"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body; font.bold: true }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.applyStrictMode(true) }
              }
              Rectangle {
                width: (parent.width - Style.space(8)) * 0.4; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.menu.text, 0.1)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.cancel"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.sessionPhase = "idle" }
              }
            }
          }

          // ---- View B2: Permanent Folder Unencrypt Confirmation ----
          Column {
            visible: root.sessionPhase === "confirm-unencrypt"
            width: parent.width
            spacing: Style.space(10)

            Text {
              textFormat: Text.PlainText
              text: strings.t("folders.unencryptHeading").arg(root.unencryptName)
              color: Commons.Color.accent
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.subtitle; font.bold: true
            }

            Text {
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.WordWrap
              text: strings.t("folders.unencryptWarning").arg(root.unencryptMountPath)
              color: Commons.Color.menu.text
              opacity: 0.88
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
            }

            Row {
              width: parent.width; spacing: Style.space(8)
              Rectangle {
                width: (parent.width - Style.space(8)) * 0.62; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.polkit.borderError, 0.78)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.confirmUnencrypt"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body; font.bold: true }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.confirmUnencryptFolder() }
              }
              Rectangle {
                width: (parent.width - Style.space(8)) * 0.38; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.menu.text, 0.1)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.cancel"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.sessionPhase = "idle" }
              }
            }
          }

          // ---- View B3: Drop-In Adapter Explicit Trust Confirmation ----
          Column {
            visible: root.sessionPhase === "confirm-trust-adapter"
            width: parent.width
            spacing: Style.space(8)

            Text {
              textFormat: Text.PlainText
              text: strings.t("adapter.trustHeading").arg(root.trustAdapterName)
              color: Commons.Color.accent
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.subtitle; font.bold: true
            }

            Text {
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.WordWrap
              text: strings.t("adapter.trustWarning")
              color: Commons.Color.menu.text
              opacity: 0.85
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
            }

            Rectangle {
              width: parent.width
              height: trustMetaCol.implicitHeight + Style.space(12)
              radius: Style.cornerRadius
              color: Util.alpha(Commons.Color.menu.text, 0.07)
              Column {
                id: trustMetaCol
                anchors.left: parent.left; anchors.right: parent.right; anchors.verticalCenter: parent.verticalCenter
                anchors.leftMargin: Style.space(10); anchors.rightMargin: Style.space(10)
                spacing: Style.space(4)
                Text { textFormat: Text.PlainText; width: parent.width; wrapMode: Text.WrapAnywhere; text: "Path: " + root.trustAdapterDir; color: Commons.Color.menu.text; opacity: 0.8; font.family: Style.font.family; font.pixelSize: Style.font.bodySmall }
                Text { textFormat: Text.PlainText; width: parent.width; wrapMode: Text.WrapAnywhere; text: root.trustAdapterCommands; color: Commons.Color.menu.text; opacity: 0.8; font.family: Style.font.family; font.pixelSize: Style.font.bodySmall }
                Text { textFormat: Text.PlainText; width: parent.width; wrapMode: Text.WrapAnywhere; text: "SHA-256: " + (root.trustAdapterLoading ? "Computing..." : (root.trustAdapterFingerprint !== "" ? root.trustAdapterFingerprint : "Unavailable")); color: Commons.Color.accent; font.family: Style.font.family; font.pixelSize: Style.font.bodySmall }
              }
            }

            Text {
              visible: root.trustAdapterNotice !== ""
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.WordWrap
              text: root.trustAdapterNotice
              color: Commons.Color.polkit.borderError
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
            }

            Row {
              width: parent.width; spacing: Style.space(8)
              Rectangle {
                readonly property bool canConfirm: !root.trustAdapterLoading && root.trustAdapterRawDir !== "" && root.trustAdapterRawFingerprint !== ""
                width: (parent.width - Style.space(8)) * 0.62; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.accent, canConfirm ? 0.85 : 0.3)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.confirmTrustAdapter"); color: Commons.Color.menu.text; opacity: parent.canConfirm ? 1.0 : 0.5; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body; font.bold: true }
                MouseArea { anchors.fill: parent; enabled: parent.canConfirm; cursorShape: parent.canConfirm ? Qt.PointingHandCursor : Qt.ArrowCursor; onClicked: root.confirmTrustAdapter() }
              }
              Rectangle {
                width: (parent.width - Style.space(8)) * 0.38; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.menu.text, 0.1)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.cancel"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.cancelTrustAdapter() }
              }
            }
          }

          // ---- View C: Review Milestones + Set Passphrase ----
          Column {
            visible: root.sessionPhase === "review"
            width: parent.width
            spacing: Style.space(8)

            Text {
              textFormat: Text.PlainText
              text: root.reviewTargetKind === "folder" ? strings.t("review.headingFolder") : strings.t("review.heading")
              color: Commons.Color.menu.text
              font.family: Style.font.menuFamily
              font.pixelSize: Style.font.subtitle
              font.bold: true
            }

            Text {
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.WordWrap
              text: strings.t("review.subtitle")
              color: Commons.Color.menu.text
              opacity: 0.75
              font.family: Style.font.menuFamily
              font.pixelSize: Style.font.bodySmall
            }

            Text {
              textFormat: Text.PlainText
              text: strings.tn("review.steps", Model.countSelected(root.reviewMilestones)).arg(Commons.I18n.formatNumber(Model.countSelected(root.reviewMilestones)))
              color: Commons.Color.accent
              font.family: Style.font.menuFamily
              font.pixelSize: Style.font.bodySmall
              font.bold: true
            }

            Flickable {
              width: parent.width
              height: Math.min(Style.space(190), Math.max(Style.space(44), milestoneCol.implicitHeight))
              contentHeight: milestoneCol.implicitHeight
              clip: true

              Column {
                id: milestoneCol
                width: parent.width
                spacing: Style.space(4)

                Text {
                  visible: root.reviewMilestones.length === 0
                  textFormat: Text.PlainText
                  text: strings.t("review.empty")
                  color: Commons.Color.menu.text
                  opacity: 0.6
                  font.family: Style.font.menuFamily
                  font.pixelSize: Style.font.bodySmall
                }

                Repeater {
                  model: root.reviewMilestones
                  delegate: Rectangle {
                    width: milestoneCol.width
                    height: Style.space(30)
                    radius: Style.cornerRadius
                    color: modelData.selected
                      ? Util.alpha(Commons.Color.accent, 0.22)
                      : Util.alpha(Commons.Color.menu.text, 0.05)

                    Row {
                      anchors.fill: parent
                      anchors.leftMargin: Style.space(10)
                      anchors.rightMargin: Style.space(10)
                      spacing: Style.space(8)

                      Text {
                        textFormat: Text.PlainText
                        anchors.verticalCenter: parent.verticalCenter
                        text: modelData.selected ? "[x]" : "[ ]"
                        color: modelData.selected ? Commons.Color.accent : Commons.Color.menu.text
                        font.family: Style.font.family
                        font.pixelSize: Style.font.bodySmall
                        font.bold: true
                      }

                      Text {
                        textFormat: Text.PlainText
                        anchors.verticalCenter: parent.verticalCenter
                        width: parent.width - Style.space(36)
                        elide: Text.ElideRight
                        text: modelData.label
                        color: Commons.Color.menu.text
                        opacity: modelData.selected ? 1.0 : 0.45
                        font.family: Style.font.menuFamily
                        font.pixelSize: Style.font.bodySmall
                      }
                    }

                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: root.reviewMilestones = Model.toggleMilestoneSelection(root.reviewMilestones, index)
                    }
                  }
                }
              }
            }

            Rectangle {
              width: parent.width; height: Style.space(34); radius: Style.cornerRadius
              color: Util.alpha(Commons.Color.menu.text, 0.08)
              TextInput {
                id: reviewPass1
                anchors.fill: parent; anchors.leftMargin: Style.space(10); anchors.rightMargin: Style.space(10)
                verticalAlignment: TextInput.AlignVCenter
                echoMode: TextInput.Password; passwordCharacter: "\u2022"
                text: root.reviewPass1Draft
                onTextEdited: root.reviewPass1Draft = text
                color: Commons.Color.menu.text
                font.family: Style.font.menuFamily; font.pixelSize: Style.font.body
                Component.onCompleted: if (root.sessionPhase === "review") Qt.callLater(function() { reviewPass1.forceActiveFocus() })
                onAccepted: reviewPass2.forceActiveFocus()
              }
              Text {
                textFormat: Text.PlainText
                anchors.left: parent.left; anchors.leftMargin: Style.space(10); anchors.verticalCenter: parent.verticalCenter
                visible: reviewPass1.text.length === 0
                text: strings.t("review.passphrase")
                color: Commons.Color.menu.text; opacity: 0.42
                font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
              }
            }

            Rectangle {
              width: parent.width; height: Style.space(34); radius: Style.cornerRadius
              color: Util.alpha(Commons.Color.menu.text, 0.08)
              TextInput {
                id: reviewPass2
                anchors.fill: parent; anchors.leftMargin: Style.space(10); anchors.rightMargin: Style.space(10)
                verticalAlignment: TextInput.AlignVCenter
                echoMode: TextInput.Password; passwordCharacter: "\u2022"
                text: root.reviewPass2Draft
                onTextEdited: root.reviewPass2Draft = text
                color: Commons.Color.menu.text
                font.family: Style.font.menuFamily; font.pixelSize: Style.font.body
                onAccepted: root.submitLockVault()
              }
              Text {
                textFormat: Text.PlainText
                anchors.left: parent.left; anchors.leftMargin: Style.space(10); anchors.verticalCenter: parent.verticalCenter
                visible: reviewPass2.text.length === 0
                text: strings.t("review.confirm")
                color: Commons.Color.menu.text; opacity: 0.42
                font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
              }
            }

            Text {
              visible: root.reviewError !== ""
              textFormat: Text.PlainText
              text: root.reviewError
              color: Commons.Color.polkit.textError
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
            }

            Row {
              width: parent.width; spacing: Style.space(8)
              Rectangle {
                width: (parent.width - Style.space(8)) * 0.65; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.accent, root.reviewLocking ? 0.35 : 0.85)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.encryptLock"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body; font.bold: true }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.submitLockVault() }
              }
              Rectangle {
                width: (parent.width - Style.space(8)) * 0.35; height: Style.space(34); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.menu.text, 0.1)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.close"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.body }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.sessionPhase = "idle" }
              }
            }
          }

          // ---- View D: One-time Offline Base32 Recovery Key Display ----
          Column {
            visible: root.sessionPhase === "recovery"
            width: parent.width
            spacing: Style.space(10)

            Text {
              textFormat: Text.PlainText
              text: strings.t("recovery.heading")
              color: Commons.Color.accent
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.subtitle; font.bold: true
            }

            Text {
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.WordWrap
              text: root.recoveryTargetKind === "folder"
                ? strings.t("recovery.warningFolder").arg(root.recoveryFolderSlug)
                : strings.t("recovery.warningRoot")
              color: Commons.Color.menu.text; opacity: 0.85
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
            }

            Rectangle {
              width: parent.width
              height: recoveryKeyLbl.implicitHeight + Style.space(16)
              radius: Style.cornerRadius
              color: Util.alpha(Commons.Color.menu.text, 0.08)
              Text {
                id: recoveryKeyLbl
                textFormat: Text.PlainText
                anchors.centerIn: parent
                width: parent.width - Style.space(16)
                wrapMode: Text.WrapAnywhere
                horizontalAlignment: Text.AlignHCenter
                text: root.recoveryKeyText
                color: Commons.Color.menu.text
                font.family: Style.font.family; font.pixelSize: Style.font.body; font.bold: true
              }
            }

            Text {
              visible: root.recoveryTargetKind === "root"
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.WordWrap
              text: strings.t("recovery.authorizeHint")
              color: Commons.Color.menu.text; opacity: 0.7
              font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall
            }

            Row {
              width: parent.width; spacing: Style.space(8)

              Rectangle {
                width: root.recoveryTargetKind === "root" ? (parent.width - Style.space(16)) / 3 : (parent.width - Style.space(8)) / 2
                height: Style.space(32); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.menu.text, 0.12)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: root.recoveryCopied ? strings.t("action.copied") : strings.t("action.copy"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall }
                MouseArea {
                  anchors.fill: parent; cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    copyKeyProc.secretToCopy = root.recoveryKeyText
                    copyKeyProc.stdinEnabled = true
                    copyKeyProc.running = true
                    root.recoveryCopied = true
                  }
                }
              }

              Rectangle {
                visible: root.recoveryTargetKind === "root"
                width: (parent.width - Style.space(16)) / 3
                height: Style.space(32); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.accent, 0.85)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.installKeys"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall; font.bold: true }
                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.authorizePendingKeys() }
              }

              Rectangle {
                width: root.recoveryTargetKind === "root" ? (parent.width - Style.space(16)) / 3 : (parent.width - Style.space(8)) / 2
                height: Style.space(32); radius: Style.cornerRadius
                color: Util.alpha(Commons.Color.menu.text, 0.1)
                Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: strings.t("action.close"); color: Commons.Color.menu.text; font.family: Style.font.menuFamily; font.pixelSize: Style.font.bodySmall }
                MouseArea {
                  anchors.fill: parent; cursorShape: Qt.PointingHandCursor
                  onClicked: {
                    root.recoveryKeyText = ""
                    root.sessionPhase = "idle"
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}

package com.mistmanager.vipvpn.core

enum class AutoPauseMode {
    Inactive,
    ActiveVpn,
    AutoPaused,
}

sealed interface AutoPauseDecision {
    data object None : AutoPauseDecision
    data class Pause(val triggerPackage: String) : AutoPauseDecision
    data object Resume : AutoPauseDecision
}

class AutoPauseStateMachine(
    val resumeDebounceMs: Long = 600L,
    val screenOffResumeDelayMs: Long = 15_000L,
) {
    init {
        require(resumeDebounceMs >= 0L) { "Задержка возобновления не может быть отрицательной." }
        require(screenOffResumeDelayMs >= 0L) {
            "Задержка возобновления при выключенном экране не может быть отрицательной."
        }
    }

    var mode: AutoPauseMode = AutoPauseMode.Inactive
        private set

    var pausedByPackage: String? = null
        private set

    var suppressedPackage: String? = null
        private set

    private var leftPausedAtMs: Long? = null
    private var screenOffAtMs: Long? = null

    private fun containsNormalized(packages: Set<String>, normalized: String): Boolean {
        if (normalized in packages) return true
        return packages.any { it.trim().lowercase() == normalized }
    }

    fun isTransientOverlay(pkg: String): Boolean {
        val normalized = pkg.trim().lowercase()
        if (normalized.isEmpty()) return false
        if (normalized in TRANSIENT_PACKAGES) return true
        if (normalized.startsWith("com.android.inputmethod.")) return true
        if (TRANSIENT_SUBSTRINGS.any { it in normalized }) return true
        return IME_SEGMENT_REGEX.containsMatchIn(normalized)
    }

    fun onVpnConnected() {
        mode = AutoPauseMode.ActiveVpn
        pausedByPackage = null
        leftPausedAtMs = null
        screenOffAtMs = null
    }

    fun onManualStop() {
        mode = AutoPauseMode.Inactive
        pausedByPackage = null
        suppressedPackage = null
        leftPausedAtMs = null
        screenOffAtMs = null
    }

    fun onManualResume() {
        suppressedPackage = pausedByPackage
        mode = AutoPauseMode.ActiveVpn
        pausedByPackage = null
        leftPausedAtMs = null
        screenOffAtMs = null
    }

    fun onScreenOff(nowMs: Long) {
        if (mode == AutoPauseMode.AutoPaused && screenOffAtMs == null) {
            screenOffAtMs = nowMs
        }
    }

    fun onScreenUnlocked() {
        screenOffAtMs = null
    }

    fun onPackagesChanged(pausedPackages: Set<String>): AutoPauseDecision {
        val suppressed = suppressedPackage
        if (suppressed != null && !containsNormalized(pausedPackages, suppressed)) {
            suppressedPackage = null
        }
        val trigger = pausedByPackage ?: return AutoPauseDecision.None
        if (mode != AutoPauseMode.AutoPaused || containsNormalized(pausedPackages, trigger.lowercase())) {
            return AutoPauseDecision.None
        }
        return resumeFromAutoPause()
    }

    fun onForegroundPackage(
        pkg: String,
        pausedPackages: Set<String>,
        nowMs: Long,
    ): AutoPauseDecision {
        if (mode == AutoPauseMode.Inactive) return AutoPauseDecision.None
        val normalized = pkg.trim().lowercase()
        if (normalized.isEmpty() || isTransientOverlay(normalized)) return AutoPauseDecision.None
        if (normalized == suppressedPackage) return AutoPauseDecision.None
        suppressedPackage = null
        screenOffAtMs = null

        val isPausedTarget = containsNormalized(pausedPackages, normalized)

        if (isPausedTarget) {
            leftPausedAtMs = null
            pausedByPackage = normalized
            return if (mode == AutoPauseMode.ActiveVpn) {
                mode = AutoPauseMode.AutoPaused
                AutoPauseDecision.Pause(normalized)
            } else {
                AutoPauseDecision.None
            }
        }

        if (mode == AutoPauseMode.AutoPaused) {
            val leftAt = leftPausedAtMs ?: nowMs.also { leftPausedAtMs = it }
            if (nowMs - leftAt >= resumeDebounceMs) {
                return resumeFromAutoPause()
            }
        }

        return AutoPauseDecision.None
    }

    fun onTick(nowMs: Long): AutoPauseDecision {
        if (mode != AutoPauseMode.AutoPaused) return AutoPauseDecision.None
        val screenOffAt = screenOffAtMs
        if (screenOffAt != null && nowMs - screenOffAt >= screenOffResumeDelayMs) {
            return resumeFromAutoPause()
        }
        val leftAt = leftPausedAtMs ?: return AutoPauseDecision.None
        return if (nowMs - leftAt >= resumeDebounceMs) {
            resumeFromAutoPause()
        } else {
            AutoPauseDecision.None
        }
    }

    private fun resumeFromAutoPause(): AutoPauseDecision.Resume {
        mode = AutoPauseMode.ActiveVpn
        pausedByPackage = null
        leftPausedAtMs = null
        screenOffAtMs = null
        return AutoPauseDecision.Resume
    }

    private companion object {
        val TRANSIENT_PACKAGES = setOf(
            "com.android.systemui",
            "android",
            "com.mistmanager.vipvpn",
            "com.google.android.inputmethod.latin",
            "com.samsung.android.honeyboard",
            "com.touchtype.swiftkey",
            "com.yandex.android.keyboard",
            "com.emoji.coolkeyboard",
            "com.chinese.keyboard.for.android",
            "com.google.android.permissioncontroller",
            "com.android.permissioncontroller",
            "com.google.android.packageinstaller",
            "com.android.packageinstaller",
            "com.miui.aod",
            "com.samsung.android.app.aodservice",
            "com.oneplus.aod",
            "com.oplus.aod",
            "com.transsion.aod",
        )

        val TRANSIENT_SUBSTRINGS = listOf(
            "inputmethod",
            "keyboard",
            "permissioncontroller",
        )

        val IME_SEGMENT_REGEX = Regex("""(^|\.)ime(\.|$)""")
    }
}

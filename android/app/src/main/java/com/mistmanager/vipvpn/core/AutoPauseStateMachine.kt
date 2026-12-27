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

class AutoPauseStateMachine(val resumeDebounceMs: Long = 600L) {
    init {
        require(resumeDebounceMs >= 0L) { "Задержка возобновления не может быть отрицательной." }
    }

    var mode: AutoPauseMode = AutoPauseMode.Inactive
        private set

    var pausedByPackage: String? = null
        private set

    private var leftPausedAtMs: Long? = null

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
    }

    fun onManualStop() {
        mode = AutoPauseMode.Inactive
        pausedByPackage = null
        leftPausedAtMs = null
    }

    fun onManualResume() {
        mode = AutoPauseMode.ActiveVpn
        pausedByPackage = null
        leftPausedAtMs = null
    }

    fun onPackagesChanged(pausedPackages: Set<String>): AutoPauseDecision {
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
        )

        val TRANSIENT_SUBSTRINGS = listOf(
            "inputmethod",
            "keyboard",
            "permissioncontroller",
        )

        val IME_SEGMENT_REGEX = Regex("""(^|\.)ime(\.|$)""")
    }
}

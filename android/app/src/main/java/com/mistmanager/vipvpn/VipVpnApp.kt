package com.mistmanager.vipvpn

import android.app.Application
import com.mistmanager.vipvpn.core.EncryptedStore
import com.mistmanager.vipvpn.core.LogRedactor
import com.mistmanager.vipvpn.engine.VpnEngineBus

class VipVpnApp : Application() {
    val store: EncryptedStore by lazy {
        EncryptedStore(directory = filesDir)
    }

    override fun onCreate() {
        super.onCreate()
        val previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                val safeMsg = LogRedactor.redact(throwable.message.orEmpty())
                val typeName = throwable.javaClass.simpleName
                VpnEngineBus.appendLog("Сбой ($typeName): $safeMsg")
            } catch (_: Throwable) {
                // Never mask the original crash.
            }
            previousHandler?.uncaughtException(thread, throwable)
        }
    }
}

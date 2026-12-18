package local.multipassport.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        android.util.Log.i("MultiPassport", "Received MY_PACKAGE_REPLACED")
        // Never prompt for consent from the background. Keep the saved request if
        // Android blocks the foreground service so opening the app can retry it.
        runCatching { Client.resumeIfRequested(context.applicationContext) }
            .onFailure { Client.notices.trySend("Проверьте состояние VPN после обновления") }
    }
}

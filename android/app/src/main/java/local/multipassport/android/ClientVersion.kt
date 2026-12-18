package local.multipassport.android

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.*
import mobile.Mobile
import org.json.JSONObject

private val pilot = BuildConfig.BUILD_TYPE == "pilot"
private val build = BuildConfig.VERSION_CODE.toLong()
private val version =
    if (pilot) "Версия ${BuildConfig.VERSION_NAME.substringBefore("-pilot.")} · пилот $build"
    else "Версия ${BuildConfig.VERSION_NAME} · сборка $build"

private data class Update(val message: String, val url: String? = null)

@Composable
fun ClientVersion() {
    val browser = LocalUriHandler.current
    var checking by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<Update?>(null) }
    LaunchedEffect(checking) {
        if (!checking) return@LaunchedEffect
        result =
            try {
                withContext(Dispatchers.IO) {
                    val json = JSONObject(Mobile.checkUpdates(pilot, build))
                    Update(json.getString("message"), json.optString("url").takeIf { it.startsWith("https://github.com/") })
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                Update("Не удалось проверить обновления на GitHub. Повторите позже.")
            }
        checking = false
    }
    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.padding(top = 6.dp)) {
        Text(version, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        TextButton(onClick = { checking = true }, enabled = !checking) {
            Text(if (checking) "Проверяем…" else "Проверить обновления")
        }
    }
    result?.let { update ->
        AlertDialog(
            onDismissRequest = { result = null },
            title = { Text("Обновления MultiPassport") },
            text = { Text("${update.message}\n\n$version") },
            confirmButton = {
                if (update.url == null) {
                    TextButton(onClick = { result = null }) { Text("Закрыть") }
                } else {
                    TextButton(onClick = {
                        result = try {
                            browser.openUri(update.url)
                            null
                        } catch (_: IllegalArgumentException) {
                            Update("Не удалось открыть выпуск в браузере.")
                        }
                    }) { Text("Открыть выпуск") }
                }
            },
            dismissButton = {
                if (update.url != null) TextButton(onClick = { result = null }) { Text("Закрыть") }
            },
        )
    }
}

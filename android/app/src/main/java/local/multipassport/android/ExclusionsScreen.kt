package local.multipassport.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal fun exclusionsDetail(saved: Set<String>, vpn: VpnApps?): String =
    when {
        vpn != null && vpn.requested != saved -> "Ожидается переподключение"
        saved.isEmpty() -> "Все приложения используют VPN"
        vpn?.lockdown == true -> "Android блокирует подключения без VPN"
        vpn != null && vpn.applied.size < saved.size ->
            "Применено ${vpn.applied.size} из ${saved.size} · проверьте список"
        else -> "Вне VPN · ${saved.size}"
    }

@Composable
internal fun ColumnScope.ExclusionsScreen(
    vpn: VpnApps?,
    openSettings: () -> Unit,
    done: () -> Unit,
) {
    val context = LocalContext.current
    val saved = remember { context.exclusions() }
    var selection by rememberSaveable { mutableStateOf<List<String>>(ArrayList(saved)) }
    val selected = selection.toSet()
    var search by rememberSaveable { mutableStateOf("") }
    var apps by remember { mutableStateOf<List<AppChoice>?>(null) }
    var failed by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) { runCatching { context.availableApps() } }
        failed = loaded.isFailure
        apps = loaded.getOrNull()
    }
    val listed =
        remember(apps, saved) {
            val installed = apps.orEmpty()
            val missing = saved - installed.map { it.key }.toSet()
            missing.map {
                AppChoice("Недоступно · убрать исключение", it.substringBefore('|'), it)
            } + installed.sortedByDescending { it.key in saved }
        }
    val matches =
        remember(listed, search) {
            listed.filter {
                it.name.contains(search.trim(), true) || it.pkg.contains(search.trim(), true)
            }
        }
    val blocked = vpn?.lockdown == true
    Text(
        "Выбранные приложения будут работать напрямую во всех сетях, с любым сервером. Весь их трафик пройдёт вне MultiPassport, включая интернет.",
        style = MaterialTheme.typography.bodyMedium,
    )
    if (blocked) {
        Text(
            "Android блокирует соединения без VPN. Исключения приостановлены.",
            color = MaterialTheme.colorScheme.error,
        )
        TextButton(onClick = openSettings) { Text("Настройки VPN Android ↗") }
    }
    OutlinedTextField(
        value = search,
        onValueChange = { search = it },
        singleLine = true,
        label = { Text("Название или пакет приложения") },
        modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
    )
    LazyColumn(Modifier.fillMaxWidth().weight(1f)) {
        when {
            failed -> item { Text("Не удалось загрузить список. Откройте раздел заново.") }
            apps == null -> item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            matches.isEmpty() -> item { Text("Нет подходящих приложений") }
            else ->
                items(matches, key = { it.key }) { app ->
                    val checked = app.key in selected
                    Row(
                        Modifier.fillMaxWidth()
                            .toggleable(
                                checked,
                                role = Role.Checkbox,
                                onValueChange = { on ->
                                    selection =
                                        ArrayList(
                                            if (on) selected + app.key else selected - app.key
                                        )
                                },
                            )
                            .padding(vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                app.name,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                app.pkg,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Checkbox(checked, onCheckedChange = null)
                    }
                }
        }
    }
    if (selected != saved && Client.running)
        Text(
            "VPN кратко переподключится. Активные сеансы могут прерваться.",
            style = MaterialTheme.typography.bodySmall,
        )
    Button(
        onClick = {
            context.saveExclusions(selected)
            done()
        },
        enabled = apps != null && selected != saved && (!blocked || saved.containsAll(selected)),
        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
    ) {
        Text("Применить · ${selected.size}")
    }
}

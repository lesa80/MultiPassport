package local.multipassport.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable
internal fun TrafficPages(screen: Screen, active: Boolean, content: @Composable (() -> Unit) -> Unit) {
    if (!active) {
        content {}
        return
    }
    val pager = rememberPagerState { 2 }
    val scope = rememberCoroutineScope()
    fun show(page: Int) { scope.launch { pager.animateScrollToPage(page) } }
    BackHandler(pager.currentPage == 1) { show(0) }
    HorizontalPager(state = pager, modifier = Modifier.fillMaxSize(), verticalAlignment = Alignment.Top) { page ->
        if (page == 0) Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
            content { show(1) }
        } else {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                TrafficScreen(screen) { show(0) }
            }
        }
    }
}

@Composable
private fun Direction(label: String, speed: Double?, total: Long?, modifier: Modifier) {
    val ink = MaterialTheme.colorScheme
    Column(modifier, verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = ink.onSurfaceVariant)
        Text(if (speed == null) "—" else amount(speed) + "/с",
            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Text("Всего " + amount(total?.toDouble()), color = ink.onSurfaceVariant,
            style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
internal fun TrafficPair(r: TrafficReading?, modifier: Modifier = Modifier) {
    Row(modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Direction("↓ Загрузка", r?.down, r?.total?.down, Modifier.weight(1f))
        Direction("↑ Отдача", r?.up, r?.total?.up, Modifier.weight(1f))
    }
}

@Composable
internal fun SessionTraffic() {
    val data by TrafficFeed.latest.collectAsState()
    TrafficPair(data.tun, Modifier.padding(horizontal = 16.dp, vertical = 12.dp))
}

internal fun Choices.visibleExits(rows: Map<String, TrafficReading> = emptyMap()): List<Pair<Lane, List<Group>>> {
    val byID = groups.associateBy { it.id }
    return listOf(
        Lane.QUEUE to active.mapNotNull { byID[it] },
        Lane.RULES to groups.filter { lane(it.id) == Lane.RULES },
        Lane.OFF to groups.filter { group ->
            lane(group.id) == Lane.OFF && rows[group.id]?.total?.let { it.up > 0 || it.down > 0 } == true
        },
    ).filter { it.second.isNotEmpty() }
}

@Composable
private fun TrafficScreen(screen: Screen, back: () -> Unit) {
    val data by TrafficFeed.latest.collectAsState()
    val collect by TrafficFeed.collecting.collectAsState()
    val ctx = LocalContext.current
    val ink = MaterialTheme.colorScheme
    val online = screen.phase == Phase.UP
    Column(Modifier.widthIn(max = 480.dp).fillMaxWidth().padding(horizontal = 20.dp)) {
        Row(Modifier.fillMaxWidth().heightIn(min = 66.dp), verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = back) { Text("Назад") }
            Text("Трафик", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Surface(shape = RoundedCornerShape(20.dp), color = ink.primary.copy(alpha = 0.09f), contentColor = ink.onSurface) {
                Column(Modifier.padding(16.dp)) {
                    Text("Туннель за сеанс", fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(10.dp))
                    TrafficPair(if (online) data.tun else null)
                }
            }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Сбор по выходам", Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                Switch(checked = collect, onCheckedChange = { TrafficFeed.toggle(ctx, it) },
                    modifier = Modifier.semantics { contentDescription = "Сбор по выходам" })
            }
            if (collect && online && data.direct != null) {
                Surface(shape = RoundedCornerShape(18.dp)) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        Text("Без прокси", fontWeight = FontWeight.SemiBold)
                        Text("Напрямую с устройства · уже входит в трафик туннеля",
                            style = MaterialTheme.typography.bodySmall, color = ink.onSurfaceVariant)
                        Spacer(Modifier.height(10.dp))
                        TrafficPair(data.direct)
                    }
                }
            }
            val hint = when {
                !collect -> "Сбор выключен. Общие счётчики туннеля продолжают работать при подключении."
                !online -> "Подключитесь к серверу, чтобы увидеть трафик."
                data.phase == "retry" -> "Нет данных по выходам. Повторим автоматически. Нужен сервер от rc.9 и доступ к статистике."
                data.phase != "live" -> "Получаем данные сервера…"
                screen.groups.visibleExits(data.rows).isEmpty() -> "Для устройства нет доступных выходов."
                else -> null
            }
            if (hint != null) Text(hint, color = ink.onSurfaceVariant)
            else {
                for ((lane, groups) in screen.groups.visibleExits(data.rows)) {
                    Text(if (lane == Lane.OFF) "Вне очереди · по явным правилам" else lane.title, color = ink.primary, style = MaterialTheme.typography.labelLarge)
                    groups.forEachIndexed { i, g ->
                        val r = data.rows[g.id]
                        Surface(shape = RoundedCornerShape(18.dp)) {
                            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text((if (lane == Lane.QUEUE) "${i + 1}. " else "") + g.name,
                                        Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                                    Text(r?.label ?: "Нет данных", style = MaterialTheme.typography.labelMedium,
                                        color = when (r?.label) {
                                            "Передача" -> if (isSystemInDarkTheme()) Color(0xff6ee3c9) else Color(0xff00705a)
                                            "Недоступен" -> ink.error
                                            else -> ink.onSurfaceVariant
                                        })
                                }
                                Spacer(Modifier.height(10.dp))
                                TrafficPair(r)
                            }
                        }
                    }
                }
                Text("Выходы учитывают данные приложений с начала сбора. Туннель включает служебные данные. При повторном подключении к статистике сервер начинает отсчёт заново. Выключение сбора сбрасывает всю разбивку.",
                    style = MaterialTheme.typography.bodySmall, color = ink.onSurfaceVariant)
            }
        }
    }
}

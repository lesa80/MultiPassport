package local.multipassport.android

import android.Manifest
import android.app.Activity
import android.content.Intent
import androidx.core.content.edit
import androidx.core.net.toUri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlin.math.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.update
import mobile.Mobile
import org.json.JSONArray
import org.json.JSONObject

private val Blue = Color(0xff245bd4)
private val Green = Color(0xff00846c)
private val Orange = Color(0xffad6009)
private val Red = Color(0xffc43149)

private enum class Page {
    HOME,
    GROUPS,
    EXCLUSIONS,
    SERVER,
    ADD,
}

private data class ServerPath(val address: String, val external: Boolean)

private data class SavedServer(
    val id: String,
    val name: String,
    val address: String,
    val paths: List<ServerPath>,
    val selected: Boolean,
)

class MainActivity : ComponentActivity() {
    private var servers by mutableStateOf(listOf<SavedServer>())
    private var page by mutableStateOf(Page.HOME)

    private suspend fun refreshServers() {
        servers =
            withContext(Dispatchers.IO) {
                val rows = JSONArray(Mobile.catalog(bindingRoot.path))
                List(rows.length()) { index ->
                    val item = rows.getJSONObject(index)
                    SavedServer(
                        item.getString("id"),
                        item.getString("name"),
                        item.getString("address"),
                        item.getJSONArray("paths").let { paths ->
                            List(paths.length()) { i ->
                                val row = paths.getJSONObject(i)
                                ServerPath(row.getString("address"), row.getBoolean("external"))
                            }
                        },
                        item.getBoolean("selected"),
                    )
                }
            }
    }

    private fun vpnSettings() {
        runCatching { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
            .onFailure { message("Откройте настройки VPN в Android") }
    }

    private fun removeServer(server: SavedServer) {
        if (enrolling || reading || server !in servers) return
        val state = Client.state.value
        if (server.selected && (state.alwaysOn || Client.running ||
                state.phase !in listOf(Phase.OFF, Phase.FAILED, Phase.DENIED))) {
            problem = if (state.alwaysOn) "Сначала отключите постоянную VPN в настройках Android."
                else "Сначала отключитесь от этого сервера."
            return
        }
        enrolling = true
        problem = ""
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    Mobile.removeServer(bindingRoot.path, server.id)
                    deleteSharedPreferences(if (server.id == "original") "client" else "client-" + server.id)
                }
                refreshServers()
                if (server.selected) {
                    code = ""
                    registered = paired
                    Client.state.value = Screen()
                    if (registered) {
                        val snapshot = JSONObject(settings.getString("snapshot", "{}")!!)
                        if (snapshot.has("Revision")) Client.state.update { it.copy(groups = choices(snapshot)) }
                    }
                    page = Page.HOME
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                problem = "Не удалось удалить сервер с устройства."
            } finally { enrolling = false }
        }
    }

    private fun changeServer(id: String? = null) {
        if (Client.state.value.alwaysOn) {
            message("Для смены сервера отключите постоянную VPN в настройках Android")
            vpnSettings()
            return
        }
        if (enrolling || reading) return
        enrolling = true
        val invitation = code.trim()
        problem = ""
        val resume = Client.running || Client.state.value.phase == Phase.CONNECTING
        lifecycleScope.launch {
            try {
                if (resume) {
                    Client.stop(this@MainActivity)
                    withTimeout(9000) {
                        while (
                            Client.running || Client.state.value.phase == Phase.CONNECTING
                        ) delay(80)
                    }
                }
                withContext(Dispatchers.IO) {
                    if (id == null)
                        Mobile.pair(
                            bindingRoot.path,
                            invitation,
                            AndroidPlatform(applicationContext),
                        )
                    else Mobile.selectServer(bindingRoot.path, id)
                }
                code = ""
                registered = true
                Client.state.value = Screen()
                runCatching {
                    val snapshot = JSONObject(settings.getString("snapshot", "{}")!!)
                    Client.state.update { it.copy(groups = choices(snapshot)) }
                }
                refreshServers()
                page = Page.HOME
            } catch (e: Exception) {
                problem =
                    when {
                        e is TimeoutCancellationException ->
                            "Дождитесь отключения и повторите попытку."
                        e is CancellationException -> throw e
                        id != null -> "Не удалось выбрать сервер"
                        e.message.orEmpty().contains("уже добавлен") -> "Этот сервер уже в списке"
                        e.message.orEmpty().contains("сертификат") ->
                            "Сертификат сервера не совпал с приглашением."
                        else -> "Не удалось добавить сервер. Проверьте код и доступность сервера."
                    }
            } finally {
                enrolling = false
                if (resume && !Client.running && paired && isActive) connect()
            }
        }
    }

    private var registered by mutableStateOf(false)
    private var enrolling by mutableStateOf(false)
    private var reading by mutableStateOf(false)
    private var code by mutableStateOf("")
    private var problem by mutableStateOf("")
    private val consent =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == Activity.RESULT_OK) startTunnel()
            else message("Без разрешения Android подключиться нельзя. Привязка сохранена.")
        }
    private val permission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    private val scan =
        registerForActivityResult(ScanContract()) { result ->
            val value = result.contents?.trim()
            if (value != null) {
                acceptInvitation(value)
            } else if (
                checkSelfPermission(Manifest.permission.CAMERA) !=
                    android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                problem = "Нет доступа к камере. Выберите изображение или вставьте код вручную."
            }
        }

    private val pickImage =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            lifecycleScope.launch {
                reading = true
                code = ""
                problem = ""
                try {
                    val value =
                        withContext(Dispatchers.IO) { readInvitationImage(contentResolver, uri) }
                    if (value == null)
                        problem = "Выберите изображение с одним QR-кодом MultiPassport"
                    else acceptInvitation(value)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    problem = "Не удалось открыть изображение. Выберите другой файл."
                } finally {
                    reading = false
                }
            }
        }

    private fun acceptInvitation(value: String) {
        code = value.takeIf { it.length <= 512 && preview(it).isNotEmpty() }.orEmpty()
        problem = if (code.isEmpty()) "Это не приглашение MultiPassport" else ""
    }

    private fun preview(value: String): String =
        runCatching { Mobile.invitationAddresses(value) }.getOrDefault("")

    private fun message(s: String) = Toast.makeText(this, s, Toast.LENGTH_LONG).show()

    private fun startTunnel() {
        if (VpnService.prepare(this) != null) return
        runCatching { Client.start(this) }
            .onFailure {
                Client.stop(this)
                message("Android не разрешил запуск VPN")
            }
        val global = getSharedPreferences("client", MODE_PRIVATE)
        if (Build.VERSION.SDK_INT >= 33 && !global.getBoolean("notified", false)) {
            global.edit { putBoolean("notified", true) }
            permission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun connect() {
        val request = VpnService.prepare(this)
        if (request != null) consent.launch(request) else startTunnel()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("page", page.name)
        super.onSaveInstanceState(outState)
    }

    override fun onStart() {
        super.onStart()
        TrafficFeed.visible.value = true
    }

    override fun onStop() {
        TrafficFeed.visible.value = false
        super.onStop()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        TrafficFeed.load(this)
        enableEdgeToEdge()
        page = savedInstanceState?.getString("page")?.let { Page.valueOf(it) } ?: Page.HOME
        registered = paired
        if (registered && !Client.running) {
            runCatching {
                val s = JSONObject(settings.getString("snapshot", "{}")!!)
                Client.state.update { it.copy(groups = choices(s)) }
            }
            runCatching { Client.resumeIfRequested(this) }
                .onFailure { message("Android не разрешил автоматический запуск VPN") }
        }
        setContent {
            val dark = isSystemInDarkTheme()
            MaterialTheme(
                colorScheme =
                    if (dark)
                        darkColorScheme(
                            primary = Color(0xffa3c0ff),
                            background = Color(0xff11151c),
                            surface = Color(0xff1e2531),
                        )
                    else
                        lightColorScheme(
                            primary = Blue,
                            background = Color(0xfff5f7fb),
                            surface = Color.White,
                            onSurface = Color(0xff152138),
                        )
            ) {
                val screen by Client.state.collectAsState()
                LaunchedEffect(registered, screen.phase, screen.serverName, page) {
                    if (registered) refreshServers()
                }
                fun back() {
                    if (enrolling || reading) return
                    code = ""
                    problem = ""
                    page = if (page == Page.ADD) Page.SERVER else Page.HOME
                }
                var explain by remember { mutableStateOf(false) }
                LaunchedEffect(Unit) { for (s in Client.notices) message(s) }
                LaunchedEffect(Unit) {
                    for (url in Client.links) {
                        runCatching {
                                startActivity(
                                    Intent(Intent.ACTION_VIEW, url.toUri())
                                        .addCategory(Intent.CATEGORY_BROWSABLE)
                                        .addFlags(
                                            Intent.FLAG_ACTIVITY_NO_HISTORY or
                                                Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS
                                        )
                                )
                            }
                            .onFailure { message("Не найден браузер") }
                    }
                }
                BackHandler(page != Page.HOME || enrolling) { back() }
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    val tint = if (screen.phase == Phase.UP) Green else Blue
                    Box(
                        Modifier.fillMaxSize()
                            .background(
                                Brush.verticalGradient(listOf(tint.copy(.07f), Color.Transparent))
                            )
                            .safeDrawingPadding()
                            .imePadding(),
                        contentAlignment = Alignment.TopCenter,
                    ) {
                        TrafficPages(screen, registered && page == Page.HOME) { openTraffic ->
                            Column(
                                Modifier.widthIn(max = 480.dp)
                                    .fillMaxWidth()
                                    .then(
                                        if (page == Page.EXCLUSIONS && registered) Modifier.fillMaxHeight()
                                        else Modifier.verticalScroll(rememberScrollState())
                                    )
                                    .padding(horizontal = 21.dp, vertical = 12.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Row(
                                    Modifier.fillMaxWidth().heightIn(min = 55.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    if (page == Page.HOME) {
                                        Image(
                                            painterResource(R.drawable.ic_app),
                                            null,
                                            Modifier.size(33.dp),
                                        )
                                        Spacer(Modifier.width(11.dp))
                                    } else
                                        TextButton(
                                            onClick = { back() },
                                            enabled = !enrolling && !reading,
                                        ) {
                                            Text("Назад")
                                        }
                                    Text(
                                        when (page) {
                                            Page.HOME -> "MultiPassport"
                                            Page.GROUPS -> "Подключения"
                                            Page.EXCLUSIONS -> "Исключения VPN"
                                            Page.SERVER -> "Серверы"
                                            Page.ADD -> "Добавить сервер"
                                        },
                                        fontSize = 21.sp,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    if (registered && page == Page.HOME) {
                                        Spacer(Modifier.weight(1f))
                                        TextButton(onClick = openTraffic) { Text("Трафик ›") }
                                    }
                                }
                                if (!registered) Welcome()
                                else
                                    when (page) {
                                        Page.HOME ->
                                            Home(screen, { page = it }) {
                                                if (screen.alwaysOn) vpnSettings()
                                                else when (screen.phase) {
                                                    Phase.OFF,
                                                    Phase.FAILED,
                                                    Phase.DENIED -> {
                                                        if (
                                                            VpnService.prepare(this@MainActivity) !=
                                                                null
                                                        )
                                                            explain = true
                                                        else connect()
                                                    }
                                                    else -> Client.stop(this@MainActivity)
                                                }
                                            }
                                        Page.GROUPS -> GroupList(screen.groups) { page = Page.HOME }
                                        Page.EXCLUSIONS -> ExclusionsScreen(screen.apps, ::vpnSettings) { page = Page.HOME }
                                        Page.SERVER -> Server(screen)
                                        Page.ADD -> Welcome()
                                    }
                                if (page == Page.HOME) ClientVersion()
                                if (!registered || page == Page.SERVER) Licenses()
                            }
                        }
                    }
                }
                if (explain)
                    AlertDialog(
                        onDismissRequest = { explain = false },
                        title = { Text("Подключение по VPN") },
                        text = {
                            Text(
                                "MultiPassport направит трафик телефона по правилам сервера. Android отключит другой VPN в этом профиле, если он запущен."
                            )
                        },
                        confirmButton = {
                            TextButton(
                                onClick = {
                                    explain = false
                                    connect()
                                }
                            ) {
                                Text("Продолжить")
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { explain = false }) { Text("Позже") }
                        },
                    )
            }
        }
    }

    @Composable
    private fun Welcome() {
        val addresses = remember(code) { preview(code) }

        Spacer(Modifier.height(24.dp))
        if (!registered)
            Text(
                "Добавьте сервер",
                fontSize = 27.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.fillMaxWidth(),
            )
        Spacer(Modifier.height(12.dp))
        Text("Откройте приглашение из раздела «Клиенты» на сервере.")
        Spacer(Modifier.height(26.dp))
        Button(
            onClick = {
                runCatching {
                        scan.launch(
                            ScanOptions()
                                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                .setPrompt("Наведите камеру на QR-код приглашения")
                                .setBeepEnabled(false)
                                .setOrientationLocked(false)
                        )
                    }
                    .onFailure {
                        problem =
                            "Камера недоступна. Выберите изображение или вставьте код вручную."
                    }
            },
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
            enabled = !enrolling && !reading,
        ) {
            Text("Сканировать QR-код")
        }
        OutlinedButton(
            onClick = {
                runCatching { pickImage.launch(arrayOf("image/*")) }
                    .onFailure { problem = "Не удалось открыть выбор файла" }
            },
            enabled = !enrolling && !reading,
            modifier = Modifier.fillMaxWidth().padding(top = 8.dp).heightIn(min = 48.dp),
        ) {
            Text(if (reading) "Читаем QR-код…" else "Выбрать изображение")
        }
        Spacer(Modifier.height(14.dp))
        OutlinedTextField(
            code,
            {
                code = it.take(512)
                problem = ""
            },
            singleLine = true,
            enabled = !enrolling && !reading,
            label = { Text("Одноразовый код") },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth(),
        )
        if (addresses.isNotEmpty()) {
            Text(
                "Адреса из приглашения",
                Modifier.fillMaxWidth().padding(top = 14.dp),
                fontWeight = FontWeight.SemiBold,
            )
            addresses.lines().forEach { endpoint ->
                Text(endpoint, Modifier.fillMaxWidth().padding(top = 4.dp))
            }
            if (addresses.contains('\n'))
                Text("Сначала локальный, затем внешний", style = MaterialTheme.typography.bodySmall)
        } else if (code.isNotBlank() && problem.isEmpty()) {
            Text("Проверьте одноразовый код", color = MaterialTheme.colorScheme.error)
        }
        if (problem.isNotEmpty())
            Text(
                problem,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(top = 10.dp),
            )
        OutlinedButton(
            onClick = { changeServer() },
            enabled = addresses.isNotEmpty() && !enrolling && !reading,
            modifier = Modifier.fillMaxWidth().padding(top = 14.dp),
        ) {
            Text(
                if (enrolling) "Добавляем…"
                else if (Client.running) "Добавить и подключиться" else "Добавить сервер"
            )
        }
    }

    @Composable
    private fun Home(screen: Screen, go: (Page) -> Unit, action: () -> Unit) {
        val phase = screen.phase
        val color =
            when (phase) {
                Phase.UP -> Green
                Phase.DENIED,
                Phase.FAILED -> Red
                Phase.RETRY,
                Phase.WAIT -> Orange
                else -> Blue
            }
        Spacer(Modifier.height(28.dp))
        Text(phase.title, fontSize = 26.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(8.dp))
        Text(
            if (screen.alwaysOn)
                listOf("Постоянная VPN", screen.detail).filter { it.isNotBlank() }.joinToString(" · ")
            else screen.detail.ifEmpty { if (phase == Phase.OFF) "Нажмите, чтобы подключиться" else "" },
            color = if (isSystemInDarkTheme()) MaterialTheme.colorScheme.onSurface else color,
            fontWeight = FontWeight.Medium,
        )
        Spacer(Modifier.height(26.dp))
        Box(Modifier.size(214.dp), contentAlignment = Alignment.Center) {
            Canvas(Modifier.fillMaxSize()) {
                val r = size.minDimension / 2
                drawCircle(color.copy(.06f), r)
                drawCircle(color.copy(.19f), r, style = Stroke(1.dp.toPx()))
                repeat(60) { n ->
                    val a = n * PI.toFloat() / 30
                    val unit = Offset(cos(a), sin(a))
                    drawLine(
                        color.copy(.55f),
                        center + unit * (r - 15.dp.toPx()),
                        center + unit * (r - 10.dp.toPx()),
                        1.1.dp.toPx(),
                    )
                }
            }
            Column(
                Modifier.size(166.dp)
                    .clip(CircleShape)
                    .background(
                        Brush.verticalGradient(
                            listOf(
                                color,
                                color.copy(
                                    red = color.red * .72f,
                                    green = color.green * .72f,
                                    blue = color.blue * .82f,
                                ),
                            )
                        )
                    )
                    .clickable(role = Role.Button, onClick = action),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                if (phase in listOf(Phase.CONNECTING, Phase.WAIT, Phase.RETRY))
                    CircularProgressIndicator(Modifier.size(40.dp), color = Color.White)
                else
                    Canvas(Modifier.size(44.dp)) {
                        drawArc(
                            Color.White,
                            -52f,
                            284f,
                            false,
                            Offset(4.dp.toPx(), 5.dp.toPx()),
                            androidx.compose.ui.geometry.Size(36.dp.toPx(), 36.dp.toPx()),
                            style = Stroke(3.7.dp.toPx(), cap = StrokeCap.Round),
                        )
                        drawLine(
                            Color.White,
                            Offset(center.x, 1.dp.toPx()),
                            Offset(center.x, 20.dp.toPx()),
                            3.7.dp.toPx(),
                            StrokeCap.Round,
                        )
                    }
                Spacer(Modifier.height(13.dp))
                Text(
                    if (screen.alwaysOn) "Настройки VPN" else phase.button,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.White,
                )
            }
        }
        if (phase == Phase.UP) SessionTraffic() else Spacer(Modifier.height(32.dp))
        Hints(screen.groups)
        Surface(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Column {
                Item(
                    screen.serverName.ifEmpty {
                        servers.firstOrNull { it.selected }?.name ?: "Сервер"
                    },
                    if (phase == Phase.UP)
                        if (screen.remote) "Через интернет" else "В локальной сети"
                    else "Выбрать сервер",
                ) {
                    go(Page.SERVER)
                }
                HorizontalDivider(Modifier.padding(horizontal = 18.dp))
                Item("Исключения VPN", exclusionsDetail(exclusions(), screen.apps)) {
                    go(Page.EXCLUSIONS)
                }
                val g = screen.groups
                if (g.groups.isNotEmpty()) {
                    HorizontalDivider(Modifier.padding(horizontal = 18.dp))
                    val order = g.active.mapNotNull { id -> g.groups.find { it.id == id }?.name }
                    Item("Подключения", order.joinToString(" → ").ifEmpty { "Только явные правила" }) {
                        go(Page.GROUPS)
                    }
                }
            }
        }
        if (screen.panel)
            TextButton(
                onClick = { Client.openPanel.trySend(Unit) },
                modifier = Modifier.padding(top = 6.dp),
            ) {
                Text("Веб-интерфейс ↗")
            }
    }

    @Composable
    private fun Item(label: String, detail: String, action: () -> Unit) {
        Row(
            Modifier.fillMaxWidth().clickable(onClick = action).padding(20.dp, 17.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(label, fontWeight = FontWeight.SemiBold)
                Text(
                    detail,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                    lineHeight = 18.sp,
                )
            }
            Text("›", fontSize = 26.sp, color = MaterialTheme.colorScheme.primary)
        }
    }

    @Composable
    private fun Hints(g: Choices) {
        if (g.groups.isEmpty()) return
        if (g.active.isEmpty())
            Text(
                "Очередь пуста. Запросы без своего маршрута отклоняются.",
                Modifier.padding(bottom = 12.dp),
                color = MaterialTheme.colorScheme.error,
            )
        if (g.disabled.isNotEmpty())
            Text(
                if (g.queueOnly) "Выключенные интерфейсы пропускаются в очереди. Явные правила сохраняются."
                else "Для правил с выключенным основным подключением соединения и DNS идут напрямую с телефона.",
                Modifier.padding(bottom = 12.dp),
                fontSize = 14.sp,
            )
    }

    @Composable
    private fun GroupList(g: Choices, done: () -> Unit) {
        var confirm by remember { mutableStateOf<Group?>(null) }
        var edit by remember(g) { mutableStateOf<String?>(null) }
        val headers = remember { mutableMapOf<Lane, Float>() }
        val centers = remember { mutableMapOf<String, Float>() }
        var target by remember { mutableStateOf<Lane?>(null) }
        fun laneAt(y: Float) = Lane.entries.lastOrNull { y >= (headers[it] ?: Float.MAX_VALUE) }
        val ids = g.queue + g.groups.map { it.id }.filterNot { it in g.queue }
        Text(
            "Перетащите интерфейс за ручку слева или откройте меню «⋯» справа. Замок означает, что выбор задан на сервере.",
            fontSize = 14.sp,
        )
        for (lane in Lane.entries) {
            val shared = lane == Lane.QUEUE
            val rows = ids.filter { g.lane(it) == lane }
            Row(
                Modifier.fillMaxWidth().heightIn(min = 54.dp)
                    .onGloballyPositioned { headers[lane] = it.positionInRoot().y },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    lane.title,
                    color = if (target == lane) MaterialTheme.colorScheme.primary else LocalContentColor.current,
                    modifier = Modifier.weight(1f),
                    fontWeight = FontWeight.SemiBold,
                )
                if (shared)
                    TextButton(
                        onClick = { Client.change(this@MainActivity) { it.copy(custom = null) } },
                        enabled = g.custom != null,
                    ) {
                        Text("Сбросить")
                    }
            }
            Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp),
                border = if (target == lane) BorderStroke(2.dp, MaterialTheme.colorScheme.primary) else null) {
                Column {
                    if (rows.isEmpty())
                        Text("Перетащите интерфейс сюда", Modifier.padding(18.dp))
                    for (id in rows) {
                        val group = g.groups.first { it.id == id }
                        val index = g.active.indexOf(id)
                        val allowed = id in g.allowed
                        fun move(pos: Int) {
                            Client.change(this@MainActivity) { it.move(id, pos) }
                            edit = null
                        }
                        key(id) {
                            var shift by remember { mutableFloatStateOf(0f) }
                            Row(
                                Modifier.fillMaxWidth()
                                    .heightIn(min = 64.dp)
                                    .onGloballyPositioned { centers[id] = it.positionInRoot().y + it.size.height / 2f }
                                    .graphicsLayer { alpha = if (shift == 0f) 1f else 0.55f }
                                    .background(MaterialTheme.colorScheme.surface)
                                    .padding(end = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Box(
                                    Modifier.size(48.dp)
                                        .pointerInput(g, id, allowed) {
                                            if (!allowed) return@pointerInput
                                            var start = 0f
                                            detectDragGestures(
                                                onDragStart = { start = centers[id] ?: 0f; shift = 0f },
                                                onDragCancel = { shift = 0f; target = null },
                                                onDragEnd = {
                                                    val y = start + shift
                                                    when (target) {
                                                        Lane.OFF -> if (lane != Lane.OFF) confirm = group
                                                        Lane.RULES -> move(-1)
                                                        Lane.QUEUE -> {
                                                            val remaining = g.queue - id
                                                            val before = g.active.firstOrNull { it != id && (centers[it] ?: Float.MAX_VALUE) > y }
                                                            move(if (before == null) remaining.size else remaining.indexOf(before))
                                                        }
                                                        null -> Unit
                                                    }
                                                    target = null
                                                    shift = 0f
                                                }
                                            ) { change, amount ->
                                                change.consume()
                                                shift += amount.y
                                                target = laneAt(start + shift)
                                            }
                                        },
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(if (allowed) "⠿" else "🔒", fontSize = 19.sp)
                                }
                                Text(
                                    (if (shared) "${index+1}. " else "") + group.name,
                                    Modifier.weight(1f).padding(end = 6.dp),
                                    fontSize = 15.sp,
                                )
                                if (allowed) {
                                    Box {
                                        IconButton(
                                            onClick = { edit = id },
                                            modifier = Modifier.semantics {
                                                contentDescription = "Действия · " + group.name
                                            },
                                        ) { Text("⋯", fontSize = 24.sp) }
                                        DropdownMenu(expanded = edit == id, onDismissRequest = { edit = null }) {
                                            if (shared && index > 0)
                                                DropdownMenuItem(
                                                    text = { Text("Выше") },
                                                    onClick = { move(g.queue.indexOf(g.active[index - 1])) },
                                                )
                                            if (shared && index in 0 until g.active.lastIndex)
                                                DropdownMenuItem(
                                                    text = { Text("Ниже") },
                                                    onClick = { move(g.queue.indexOf(g.active[index + 1])) },
                                                )
                                            if (lane == Lane.OFF)
                                                DropdownMenuItem(
                                                    text = { Text("Восстановить на прежнем месте") },
                                                    onClick = {
                                                        edit = null
                                                        Client.change(this@MainActivity) {
                                                            if (id in it.allowed && id in it.disabled) it.toggle(id) else it
                                                        }
                                                    },
                                                )
                                            if (!shared)
                                                DropdownMenuItem(
                                                    text = { Text("В конец очереди") },
                                                    onClick = { move(g.queue.size) },
                                                )
                                            if (lane != Lane.RULES)
                                                DropdownMenuItem(
                                                    text = { Text("Перенести в «Только для правил»") },
                                                    onClick = { move(-1) },
                                                )
                                            if (lane != Lane.OFF)
                                                DropdownMenuItem(
                                                    text = { Text("Временно отключить") },
                                                    onClick = {
                                                        edit = null
                                                        confirm = group
                                                    },
                                                )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(15.dp))
        Hints(g)
        Button(onClick = done, modifier = Modifier.fillMaxWidth()) { Text("Готово") }
        confirm?.let { group ->
            AlertDialog(
                onDismissRequest = { confirm = null },
                title = { Text("Выключить «${group.name}»?") },
                text = {
                    Text(
                        if (g.queueOnly) "Запросы по очереди пропустят этот интерфейс. Явные правила продолжат работать."
                        else "Если это подключение первое в явном правиле, соединение и DNS пойдут напрямую с телефона. Связанные соединения закроются."
                    )
                },
                confirmButton = {
                    TextButton(
                        onClick = {
                            Client.change(this@MainActivity) {
                                if (group.id in it.allowed && group.id !in it.disabled) it.toggle(group.id) else it
                            }
                            confirm = null
                        }
                    ) {
                        Text("Выключить")
                    }
                },
                dismissButton = { TextButton(onClick = { confirm = null }) { Text("Отмена") } },
            )
        }
    }

    @Composable
    private fun Licenses() {
        var visible by rememberSaveable { mutableStateOf(false) }
        TextButton(onClick = { visible = true }) { Text("Лицензии") }
        if (!visible) return
        val paragraphs = remember {
            assets.open("NOTICES.txt").bufferedReader().use { it.readText() }.split("\n\n")
        }
        AlertDialog(
            onDismissRequest = { visible = false },
            title = { Text("Лицензии") },
            text = {
                LazyColumn(Modifier.heightIn(max = 420.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    items(paragraphs) { Text(it, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = { TextButton(onClick = { visible = false }) { Text("Закрыть") } },
        )
    }

    @Composable
    private fun Server(s: Screen) {
        var removing by remember { mutableStateOf<SavedServer?>(null) }
        var refresh by remember { mutableIntStateOf(0) }
        var checks by remember(servers, s.endpoint, refresh) { mutableStateOf<JSONObject?>(null) }
        LaunchedEffect(servers, s.endpoint, refresh) {
            if (servers.isEmpty()) return@LaunchedEffect
            checks = withContext(Dispatchers.IO) {
                runCatching {
                    val probe = AndroidPlatform(applicationContext, links = connectivity.physical(), catalogOnly = true)
                    JSONObject(Mobile.probePaths(bindingRoot.path, probe))
                }.getOrElse { JSONObject() }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            TextButton(onClick = { refresh++ }, enabled = checks != null) {
                Text(if (checks == null) "Проверяем адреса…" else "Проверить снова")
            }
        }
        removing?.let { server ->
            AlertDialog(
                onDismissRequest = { removing = null },
                title = { Text("Удалить «" + server.name + "» с устройства?") },
                text = { Text(server.address + "\nЛокальная привязка и настройки этого сервера будут удалены. Для повторного подключения понадобится новый код.") },
                confirmButton = {
                    TextButton(onClick = { removing = null; removeServer(server) }) {
                        Text("Удалить", color = MaterialTheme.colorScheme.error)
                    }
                },
                dismissButton = { TextButton(onClick = { removing = null }) { Text("Отмена") } }
            )
        }
        Spacer(Modifier.height(16.dp))
        Surface(shape = RoundedCornerShape(20.dp), modifier = Modifier.fillMaxWidth()) {
            Column {
                servers.forEachIndexed { index, server ->
                    if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 18.dp))
                    Row(
                        Modifier.fillMaxWidth()
                            .clickable(enabled = !enrolling && !server.selected) {
                                changeServer(server.id)
                            }
                            .padding(18.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(server.name, fontWeight = FontWeight.SemiBold)
                            val active = if (server.selected && s.phase == Phase.UP) s.endpoint else ""
                            val answers = checks?.optJSONObject(server.id)
                            val paths = if (active.isNotEmpty() && server.paths.none { it.address == active })
                                server.paths + ServerPath(active, s.remote) else server.paths
                            if (server.selected && active.isEmpty())
                                Text("Выбран", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                            paths.forEach { path ->
                                val current = active == path.address
                                val label = if (path.external) "Внешний" else "Локальный"
                                val status = when {
                                    current -> "Активен"
                                    checks == null -> "Проверка…"
                                    answers?.has(path.address) != true -> "Не проверен"
                                    answers.optBoolean(path.address) -> "Доступен"
                                    else -> "Нет связи"
                                }
                                Spacer(Modifier.height(8.dp))
                                Text("$label · $status", style = MaterialTheme.typography.bodySmall,
                                    color = if (current) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontWeight = if (current) FontWeight.Bold else FontWeight.Normal)
                                Text(path.address, style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                        if (server.selected)
                            Text("✓", color = MaterialTheme.colorScheme.primary, fontSize = 22.sp)
                        TextButton(onClick = { removing = server }, enabled = !enrolling) {
                            Text("Удалить", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
        if (enrolling) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (problem.isNotEmpty()) Text(problem, color = MaterialTheme.colorScheme.error)
        TextButton(onClick = { vpnSettings() }) { Text("Постоянная VPN в настройках Android ↗") }
        OutlinedButton(
            onClick = {
                code = ""
                problem = ""
                page = Page.ADD
            },
            enabled = !enrolling,
            modifier = Modifier.fillMaxWidth().padding(top = 16.dp).heightIn(min = 48.dp),
        ) {
            Text("Добавить сервер")
        }
        if (s.recoveries.isNotEmpty()) {
            var expanded by rememberSaveable { mutableStateOf(false) }
            TextButton(onClick = { expanded = !expanded }) { Text("Последние восстановления") }
            if (expanded)
                s.recoveries.forEach {
                    Text(
                        it,
                        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                        fontSize = 14.sp,
                    )
                }
        }
    }
}

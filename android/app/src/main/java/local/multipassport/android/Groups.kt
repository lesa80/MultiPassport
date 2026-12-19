package local.multipassport.android

import android.content.Context
import java.io.File
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

enum class Lane(val title: String) {
    QUEUE("Очередь"), RULES("Только для правил"), OFF("Отключённые")
}

data class Group(val id: String, val name: String, val lockedOff: Boolean = false)

data class Choices(
    val groups: List<Group> = emptyList(),
    val allowed: Set<String> = emptySet(),
    val defaults: List<String> = emptyList(),
    val custom: List<String>? = null,
    val disabled: Set<String> = emptySet(),
    val revision: String = "",
    val queueOnly: Boolean = false,
) {
    val queue
        get() = (custom ?: defaults).distinct().filter { it in allowed }

    val active
        get() = queue.filterNot { it in disabled }

    fun lane(id: String) = when {
        id in disabled || groups.any { it.id == id && it.lockedOff } -> Lane.OFF
        id in queue -> Lane.QUEUE
        else -> Lane.RULES
    }

    fun move(id: String, to: Int): Choices {
        if (id !in allowed) return this
        val next = (queue - id).toMutableList()
        if (to >= 0) next.add(to.coerceAtMost(next.size), id)
        return copy(custom = if (next == queue) custom else next, disabled = disabled - id)
    }

    fun toggle(id: String) = copy(disabled = if (id in disabled) disabled - id else disabled + id)
}

private fun JSONArray?.strings() = List(this?.length() ?: 0) { this!!.getString(it) }

private val Context.selection
    get() = File(bindingDir, "group-switches.json")

private fun Context.readGroups() =
    if (selection.exists()) JSONObject(selection.readText()) else JSONObject()

fun Context.choices(s: JSONObject): Choices {
    val rev = s.getString("Revision")
    val items = s.optJSONArray("Groups")
    val groups =
        List(items?.length() ?: 0) { i ->
            val g = items!!.getJSONObject(i)
            Group(g.getString("id"), g.getString("name"))
        }
    val outside = s.optJSONArray("Outside")
    val locked = List(outside?.length() ?: 0) { i ->
        val g = outside!!.getJSONObject(i)
        Group(g.getString("id"), g.getString("name"), g.optBoolean("disabled"))
    }
    val defaults = s.optJSONArray("DefaultQueue").strings()
    val allowed = s.optJSONArray("QueueGroups")?.strings() ?: defaults
    val entry = readGroups().optJSONObject(rev)
    val ids = groups.map { it.id }.toSet()
    return Choices(
        groups + locked,
        allowed.intersect(ids),
        defaults,
        entry?.optJSONArray("queue")?.strings(),
        entry?.optJSONArray("disabled").strings().intersect(ids),
        rev,
        s.optBoolean("QueueOnly", false),
    )
}

fun Context.persist(before: Choices, after: Choices) {
    require(before.revision == after.revision && after.revision.isNotBlank())
    val all = readGroups()
    val row = all.optJSONObject(after.revision) ?: JSONObject()
    val changes = row.optJSONObject("changes") ?: JSONObject()
    for (g in after.groups) {
        if ((g.id in before.disabled) != (g.id in after.disabled))
            changes.put(g.id, UUID.randomUUID().toString())
    }
    if (before.custom != after.custom) row.put("queueChange", UUID.randomUUID().toString())
    row.put("changes", changes).put("disabled", JSONArray(after.disabled))
    if (after.custom == null) row.remove("queue") else row.put("queue", JSONArray(after.queue))
    all.put(after.revision, row)
    val tmp = File.createTempFile("groups-", ".json", bindingDir)
    try {
        tmp.writeText(all.toString())
        check(tmp.renameTo(selection))
    } finally {
        tmp.delete()
    }
}

import Foundation

struct ClientGroup: Decodable, Identifiable, Equatable {
    let id, name: String
    var disabled: Bool? = nil // server-owned rows outside the client queue
}

// Store stable IDs. A new server group stays out of a customized queue
// until the user adds it or restores the server order.
struct GroupOrder: Equatable {
    let allowed: [String]
    let recommended: [String]
    let supportsQueue: Bool
    let custom: [String]?
    var ids: [String] { (custom ?? recommended).filter(allowed.contains) }

    init(allowed: [String], custom: [String]?, recommended: [String]? = nil) {
        self.allowed = allowed
        self.recommended = recommended ?? allowed
        self.supportsQueue = recommended != nil || !allowed.isEmpty
        self.custom = custom
    }

    func reset() -> GroupOrder {
        GroupOrder(allowed:allowed,custom:nil,recommended:supportsQueue ? recommended : nil)
    }

    func moving(_ id: String, to index: Int?) -> GroupOrder {
        guard allowed.contains(id) else { return self }
        var next = ids.filter { $0 != id }
        if let index { next.insert(id, at:max(0,min(index,next.count))) }
        return next == ids ? self : GroupOrder(allowed:allowed,custom:next,recommended:recommended)
    }
}

// The capture worker and the optional local proxy both read this file for
// each new flow. A binding is stable across rule edits and server addresses.
struct GroupPreferences {
    let file: URL
    init(directory: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/MultiPassport2")) {
        file = directory.appendingPathComponent("group-switches.json")
    }
    private struct Selection: Codable {
        var disabled: [String] = []
        var changes: [String:String] = [:]
        var queue: [String]?
        var queueChange: String?

        init() {}
        init(from decoder: Decoder) throws {
            // Older clients stored only the array of disabled IDs.
            if let old = try? decoder.singleValueContainer().decode([String].self) {
                disabled = old
                return
            }
            let fields = try decoder.container(keyedBy:CodingKeys.self)
            disabled = try fields.decode([String].self,forKey:.disabled)
            changes = try fields.decode([String:String].self,forKey:.changes)
            queue = try fields.decodeIfPresent([String].self,forKey:.queue)
            queueChange = try fields.decodeIfPresent(String.self,forKey:.queueChange)
        }
    }
    private func read() throws -> [String:Selection] {
        do {
            return try JSONDecoder().decode([String:Selection].self, from:Data(contentsOf:file))
        } catch CocoaError.fileReadNoSuchFile { return [:] }
    }
    func excluded(for binding: String) throws -> Set<String> {
        Set(try read()[binding]?.disabled ?? [])
    }
    func order(for binding: String, allowed: [String], recommended: [String]? = nil) throws -> GroupOrder {
        let saved = try read()[binding]?.queue
        var seen = Set<String>()
        return GroupOrder(allowed:allowed,custom:saved?.filter { seen.insert($0).inserted },recommended:recommended)
    }
    func saveOrder(_ order: GroupOrder, for binding: String) throws {
        try save(nil, order:order, for:binding)
    }

    // A drag can change order and enable a row together. Publish one snapshot.
    func save(_ excluded: Set<String>?, order: GroupOrder? = nil, for binding: String) throws {
        var entries = try read()
        var selection = entries[binding] ?? Selection()
        let changed = excluded?.symmetricDifference(selection.disabled) ?? []
        let reordered = order != nil && order?.custom != selection.queue
        guard reordered || !changed.isEmpty else { return }
        if reordered {
            selection.queue = order?.custom
            selection.queueChange = UUID().uuidString
        }
        if let excluded {
            for id in changed { selection.changes[id] = UUID().uuidString }
            selection.disabled = excluded.sorted()
        }
        entries[binding] = selection
        try JSONEncoder().encode(entries).write(to:file, options:.atomic)
    }
}

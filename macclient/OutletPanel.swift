import SwiftUI

private let detailColor = Color.primary.opacity(0.63)

enum TrafficDirection {
    case download, upload

    var title: String { self == .download ? "Загрузка" : "Отдача" }
    var symbol: String { self == .download ? "arrow.down" : "arrow.up" }
    func color(_ scheme: ColorScheme) -> Color {
        switch self {
        case .download: return scheme == .dark ? .mint : Color(red:0,green:0.44,blue:0.36)
        case .upload: return scheme == .dark ? .cyan : Color(red:0.12,green:0.36,blue:0.76)
        }
    }

    static func speed(_ value: Double?, size: CGFloat) -> AttributedString {
        let formatted = value.map { TrafficMeter.format($0) + "/с" } ?? "—"
        var text = AttributedString(formatted)
        text.font = .system(size:size,weight:.semibold)
        if let space = text.range(of:" ") {
            text[space.lowerBound...].font = .system(size:11,weight:.medium)
        }
        return text
    }
}

struct OutletPanel: View {
    @ObservedObject var monitor: OutletMonitor
    let queue, rules, disabled: [ClientGroup]

    var body: some View {
        VStack(alignment:.leading,spacing:0) {
            HStack(spacing:8) {
                VStack(alignment:.leading,spacing:4) {
                    Text("Трафик по выходам").font(.system(size:17,weight:.semibold))
                    if let start = monitor.started {
                        Text("Этот Mac · с \(start.formatted(date:.omitted,time:.shortened))")
                            .font(.system(size:12)).monospacedDigit().foregroundStyle(detailColor)
                    }
                }
                .help("«Без прокси» учитывает прямые соединения этого Mac внутри TUN. Остальные выходы измеряет сервер. Заголовки IP в панель не входят.")
                Spacer(minLength:0)
                Toggle("Сбор",isOn:$monitor.enabled)
                    .toggleStyle(.switch).controlSize(.small)
                    .accessibilityLabel("Собирать статистику по выходам")
                    .help("Выключение сбросит итоги по выходам. Общие счётчики продолжат работать.")
            }.padding(.horizontal,18).padding(.top,20).padding(.bottom,8)

            if monitor.status.isEmpty || monitor.direct != nil {
                ScrollView {
                    VStack(alignment:.leading,spacing:18) {
                        if monitor.status.isEmpty {
                            section("Очередь",queue,numbered:true)
                            section("Только для правил",rules)
                        } else {
                            Text(monitor.status).font(.callout).foregroundStyle(detailColor)
                        }
                        if let direct = monitor.direct {
                            section("С устройства",[ClientGroup(id:"",name:"Без прокси")],direct:direct)
                        }
                        if monitor.status.isEmpty { section("Отключённые",disabled) }
                    }
                    .padding(.horizontal,14).padding(.top,12).padding(.bottom,18)
                }.scrollBounceBehavior(.basedOnSize)
            } else {
                VStack(spacing:8) {
                    Image(systemName:monitor.enabled ? "chart.bar" : "pause.circle")
                        .font(.system(size:25)).foregroundStyle(detailColor)
                    Text(monitor.status).font(.headline)
                    if !monitor.enabled {
                        Text("Общие счётчики работают. При включении сбор начнётся с нуля.")
                            .font(.callout).foregroundStyle(detailColor)
                    }
                }.multilineTextAlignment(.center).padding(24)
                 .frame(maxWidth:.infinity,maxHeight:.infinity)
            }
        }
        .frame(width:332)
        .background(Color(nsColor:.windowBackgroundColor).overlay(Color.primary.opacity(0.032)))
    }

    @ViewBuilder private func section(_ title:String,_ groups:[ClientGroup],numbered:Bool = false,direct:OutletReading? = nil) -> some View {
        if !groups.isEmpty {
            VStack(alignment:.leading,spacing:7) {
                Text(title).font(.system(size:12,weight:.semibold)).foregroundStyle(detailColor)
                    .padding(.horizontal,5).accessibilityAddTraits(.isHeader)
                VStack(spacing:0) {
                    ForEach(Array(groups.enumerated()),id:\.element.id) { index,group in
                        if index > 0 { Divider().padding(.horizontal,14) }
                        OutletRow(group:group,rank:numbered ? index + 1 : nil,reading:direct ?? monitor.readings[group.id], isDirect:direct != nil)
                    }
                }
                .background(Color(nsColor:.controlBackgroundColor),in:RoundedRectangle(cornerRadius:14))
                .overlay(RoundedRectangle(cornerRadius:14).strokeBorder(.primary.opacity(0.055)))
            }
        }
    }
}

private struct OutletRow: View {
    let group: ClientGroup
    let rank: Int?
    let reading: OutletReading?
    let isDirect: Bool
    @Environment(\.colorScheme) private var scheme

    private var status: (label:String, icon:String, color:Color) {
        switch reading?.availability {
        case .active: return ("Активен","waveform",TrafficDirection.download.color(scheme))
        case .ready where isDirect: return ("Нет трафика","minus.circle",.secondary)
        case .ready: return ("Доступен","checkmark.circle",.secondary)
        case .unavailable: return ("Нет маршрута","exclamationmark.triangle",.orange)
        case .paused: return ("Пауза","pause.circle",.orange)
        default: return ("Нет данных","questionmark.circle",.secondary)
        }
    }

    var body: some View {
        VStack(alignment:.leading,spacing:10) {
            HStack(spacing:7) {
                if let rank {
                    Text(String(rank)).font(.system(size:11,weight:.medium).monospacedDigit())
                        .foregroundStyle(detailColor).frame(width:18,height:18)
                        .background(.quaternary,in:RoundedRectangle(cornerRadius:5))
                }
                Text(group.name).font(.system(size:13,weight:.semibold))
                    .lineLimit(1).truncationMode(.middle).help(group.name)
                Spacer(minLength:0)
                HStack(spacing:4) {
                    Image(systemName:status.icon).foregroundStyle(status.color).accessibilityHidden(true)
                    Text(status.label).foregroundStyle(reading?.availability == .active ? status.color : detailColor)
                }.font(.system(size:11,weight:.medium)).fixedSize()
            }
            if let reading, reading.showsCounters {
                HStack(spacing:10) {
                    value(.download,reading.down,reading.row.down)
                    value(.upload,reading.up,reading.row.up)
                }.monospacedDigit()
            }
        }.padding(.horizontal,14).padding(.vertical,13)
    }

    private func value(_ direction:TrafficDirection,_ speed:Double?,_ bytes:UInt64) -> some View {
        let total = TrafficMeter.format(Double(bytes))
        let rate = speed.map { TrafficMeter.format($0) + "/с" } ?? "Нет замера"
        return VStack(alignment:.leading,spacing:3) {
            HStack(alignment:.firstTextBaseline,spacing:4) {
                Image(systemName:direction.symbol).font(.system(size:13,weight:.semibold))
                    .foregroundStyle(direction.color(scheme)).frame(width:14)
                Text(TrafficDirection.speed(speed,size:17))
                    .foregroundStyle(speed == 0 ? detailColor : Color.primary)
            }
            Text("Всего \(total)").font(.system(size:11)).foregroundStyle(detailColor).padding(.leading,18)
        }
        .lineLimit(1).minimumScaleFactor(0.85).frame(maxWidth:.infinity,alignment:.leading)
        .accessibilityElement(children:.ignore).accessibilityLabel(direction.title)
        .accessibilityValue("\(rate), всего \(total)").help("\(direction.title) · \(rate) · всего \(total)")
    }
}

import Foundation

@main struct OutletMonitorTest {
    static func main() throws {
        let first = try JSONDecoder().decode(OutletFrame.self,from:Data(#"{"millis":20,"rows":{"a":{"down":5000000000,"up":123}}}"#.utf8))
        let next = OutletFrame(millis:2520, rows:[
            "a":.init(down:5_025_000_000,up:623,state:"ready"),
            "b":.init(down:42,up:0,state:"paused")])
        let rows = OutletReading.readings(next,after:first)
        precondition(rows["a"]?.down == 10_000_000 && rows["a"]?.up == 200)
        precondition(rows["b"]?.down == nil && rows["b"]?.row.state == "paused")
        precondition(OutletReading.readings(first,after:next)["a"]?.down == nil)
        precondition(OutletReading.readings(first,after:nil)["a"]?.up == nil)
        precondition(rows["a"]?.availability == .active && rows["b"]?.availability == .paused)
        precondition(rows["b"]?.showsCounters == true)
        func idle(_ state: String?, bytes: UInt64 = 0) -> OutletReading {
            OutletReading(row:.init(down:bytes,up:0,state:state),down:0,up:0)
        }
        precondition(idle("unavailable").availability == .unavailable && !idle("unavailable").showsCounters)
        precondition(idle("unavailable",bytes:150).showsCounters)
        precondition(idle("ready").availability == .ready && idle("ready").showsCounters)
        precondition(idle(nil).availability == .unknown && !idle(nil).showsCounters)
        let paused = OutletReading(row:.init(down:0,up:35,state:"paused"),down:0,up:12)
        precondition(paused.availability == .paused && paused.showsCounters)
        print("Проверены скорости, первый замер, смена сеанса, статусы и видимость счётчиков")
    }
}

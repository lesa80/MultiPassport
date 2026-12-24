import Foundation

@main struct TrafficTest {
    static func main() {
        var meter = TrafficMeter()
        precondition(TunnelBytes.read(index: 0) == nil)
        meter.sample(nil, at: 0)
        precondition(meter.total == nil)
        let base: UInt64 = 16_000_000_000
        meter.sample(TunnelBytes(received: base, sent: 10), at: 1)
        precondition(meter.total == TunnelBytes() && meter.download == nil)
        let bytes = TunnelBytes(received: base + 15_500_000, sent: 2_250_010)
        meter.sample(bytes, at: 2.25)
        precondition(meter.download == 12_400_000 && meter.upload == 1_800_000)
        precondition(meter.total == TunnelBytes(received: 15_500_000, sent: 2_250_000))
        meter.sample(bytes, at: 3.25)
        precondition(meter.download == 0 && meter.upload == 0)
        meter.sample(nil, at: 4.25)
        precondition(meter.download == nil && meter.upload == nil)
        meter.sample(TunnelBytes(received: base + 15_500_200, sent: 2_250_030), at: 5.25)
        precondition(meter.download == 100 && meter.upload == 10)
        meter.sample(TunnelBytes(received: base + 15_501_000, sent: 2_250_110), at: 123)
        precondition(meter.download == nil && meter.upload == nil)
        meter.sample(TunnelBytes(), at: 124)
        precondition(meter.total == TunnelBytes(received: 15_501_000, sent: 2_250_100))
        meter.sample(TunnelBytes(received: 123, sent: 456), at: 125)
        precondition(meter.download == 123 && meter.upload == 456)
        precondition(TrafficMeter.format(0) == "0 Б")
        precondition(TrafficMeter.format(12_400_000) == "12,4 МБ")
        precondition(TrafficMeter.format(2_460_000_000) == "2,46 ГБ")
        precondition(TrafficMeter.format(999_999) == "1,0 МБ")
        precondition(TrafficMeter.format(16_499_000_000) == "16,5 ГБ")
        print("Проверены скорость, объём, сброс счётчиков, пропуски и формат единиц")
    }
}

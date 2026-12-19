package local.multipassport.android

import android.net.DnsResolver
import android.net.Network
import android.os.CancellationSignal
import java.net.InetAddress
import java.net.InetSocketAddress
import java.io.DataInputStream
import kotlin.coroutines.resume
import kotlinx.coroutines.*

// Do not accept a cached synthetic address as evidence that the TUN is alive.
internal suspend fun probe(vpn: Network, challenge: String) {
    val (name, ticket) = challenge.split(' ')
    require(ticket.length == 64)
    val ip =
        withTimeoutOrNull(5000) { retryTunnelDns { queryTunnelDns(vpn, name) } }
            ?: throw ProbeFailure(ProbeStage.DNS)

    try {
        checkSession(vpn, ip, ticket)
    } catch (cancel: CancellationException) {
        throw cancel
    } catch (error: Exception) {
        throw ProbeFailure(ProbeStage.SESSION, error)
    }
}

private suspend fun queryTunnelDns(vpn: Network, name: String): InetAddress? =
    suspendCancellableCoroutine<InetAddress?> { result ->
        val signal = CancellationSignal()
        result.invokeOnCancellation { signal.cancel() }
        DnsResolver.getInstance()
            .query(
                vpn,
                name,
                DnsResolver.TYPE_A,
                DnsResolver.FLAG_NO_CACHE_LOOKUP,
                Dispatchers.IO.asExecutor(),
                signal,
                object : DnsResolver.Callback<List<InetAddress>> {
                    override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                        result.resume(
                            answer.firstOrNull {
                                rcode == 0 && it.hostAddress == "198.18.0.3"
                            }
                        )
                    }

                    override fun onError(error: DnsResolver.DnsException) = result.resume(null)
                },
            )
    }

private suspend fun checkSession(vpn: Network, ip: InetAddress, ticket: String) {
    vpn.socketFactory.createSocket().use { raw ->
        bounded(12_000, { raw.close() }) {
            raw.connect(InetSocketAddress(ip, 443), 2000)
            raw.soTimeout = 9500
            raw.getOutputStream().write(ticket.take(32).toByteArray(Charsets.US_ASCII))
            val reply = ByteArray(32)
            DataInputStream(raw.getInputStream()).readFully(reply)
            check(reply.toString(Charsets.US_ASCII) == ticket.takeLast(32))
        }
    }
}

package local.multipassport.android

import android.net.DnsResolver
import android.net.Network
import android.os.CancellationSignal
import java.net.InetAddress
import java.net.InetSocketAddress
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.coroutines.resume
import kotlinx.coroutines.*

// Do not accept a cached synthetic address as evidence that the TUN is alive.
internal suspend fun probe(vpn: Network, name: String) {
    val ip =
        withTimeoutOrNull(5000) { retryTunnelDns { queryTunnelDns(vpn, name) } }
            ?: throw ProbeFailure(ProbeStage.DNS)

    try {
        checkHttps(vpn, name, ip)
    } catch (cancel: CancellationException) {
        throw cancel
    } catch (error: Exception) {
        throw ProbeFailure(ProbeStage.HTTPS, error)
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
                                rcode == 0 && it.hostAddress?.startsWith("198.18.") == true
                            }
                        )
                    }

                    override fun onError(error: DnsResolver.DnsException) = result.resume(null)
                },
            )
    }

private suspend fun checkHttps(vpn: Network, name: String, ip: InetAddress) {
    vpn.socketFactory.createSocket().use { raw ->
        bounded(16_000, { raw.close() }) {
            raw.connect(InetSocketAddress(ip, 443), 6000)
            raw.soTimeout = 10000
            val tls = SSLSocketFactory.getDefault() as SSLSocketFactory
            (tls.createSocket(raw, name, 443, true) as SSLSocket).use {
                it.sslParameters =
                    it.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                it.startHandshake()
            }
        }
    }
}

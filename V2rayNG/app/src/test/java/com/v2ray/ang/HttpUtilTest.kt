package com.v2ray.ang

import com.v2ray.ang.dto.UrlContentRequest
import com.v2ray.ang.dto.entities.SubscriptionItem
import com.v2ray.ang.util.HttpUtil
import com.v2ray.ang.util.JsonUtil
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLServerSocket
import kotlin.concurrent.thread

class HttpUtilTest {

    @Test
    fun testIdnToASCII() {
        // Regular URL remains unchanged
        val regularUrl = "https://example.com/path"
        assertEquals(regularUrl, HttpUtil.toIdnUrl(regularUrl))

        // Non-ASCII URL converts to ASCII (Punycode)
        val nonAsciiUrl = "https://例子.测试/path"
        val expectedNonAscii = "https://xn--fsqu00a.xn--0zwm56d/path"
        assertEquals(expectedNonAscii, HttpUtil.toIdnUrl(nonAsciiUrl))

        // Mixed URL only converts the host part
        val mixedUrl = "https://例子.com/测试"
        val expectedMixed = "https://xn--fsqu00a.com/测试"
        assertEquals(expectedMixed, HttpUtil.toIdnUrl(mixedUrl))

        // URL with Basic Authentication using regular domain
        val basicAuthUrl = "https://user:password@example.com/path"
        assertEquals(basicAuthUrl, HttpUtil.toIdnUrl(basicAuthUrl))

        // URL with Basic Authentication using non-ASCII domain
        val basicAuthNonAscii = "https://user:password@例子.测试/path"
        val expectedBasicAuthNonAscii = "https://user:password@xn--fsqu00a.xn--0zwm56d/path"
        assertEquals(expectedBasicAuthNonAscii, HttpUtil.toIdnUrl(basicAuthNonAscii))

        // URL with non-ASCII username and password
        val nonAsciiAuth = "https://用户:密码@example.com/path"
        // Basic auth credentials should remain unchanged as they're percent-encoded separately
        assertEquals(nonAsciiAuth, HttpUtil.toIdnUrl(nonAsciiAuth))
    }

    @Test
    fun testAllowInsecureHttpsBypassesExpiredUntrustedIpCert(@TempDir tempDir: Path) {
        val password = "changeit".toCharArray()
        val keystoreFile = tempDir.resolve("expired-selfsigned.p12").toFile()
        generateExpiredSelfSignedKeystore(keystoreFile, String(password))

        val keyStore = KeyStore.getInstance("PKCS12").apply {
            keystoreFile.inputStream().use { load(it, password) }
        }
        val keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(keyStore, password)
        }
        val serverSslContext = SSLContext.getInstance("TLS").apply {
            init(keyManagerFactory.keyManagers, null, null)
        }

        val responseBody = "vless://example-subscription-body"
        val serverReady = CountDownLatch(1)
        val serverSocket = serverSslContext.serverSocketFactory.createServerSocket(
            0,
            10,
            InetAddress.getByName("127.0.0.1")
        ) as SSLServerSocket

        val serverThread = thread(isDaemon = true) {
            serverReady.countDown()
            repeat(2) {
                try {
                    serverSocket.accept().use { socket ->
                        socket.soTimeout = 5000
                        val reader = BufferedReader(InputStreamReader(socket.inputStream, StandardCharsets.UTF_8))
                        while (true) {
                            val line = reader.readLine()
                            if (line.isNullOrEmpty()) break
                        }
                        val payload = responseBody.toByteArray(StandardCharsets.UTF_8)
                        val response = buildString {
                            append("HTTP/1.1 200 OK\r\n")
                            append("Content-Type: text/plain; charset=utf-8\r\n")
                            append("Content-Length: ${payload.size}\r\n")
                            append("Connection: close\r\n")
                            append("\r\n")
                        }.toByteArray(StandardCharsets.UTF_8)
                        socket.outputStream.write(response)
                        socket.outputStream.write(payload)
                        socket.outputStream.flush()
                    }
                } catch (_: Exception) {
                    // Expected on the first connection when strict TLS verification rejects the cert
                }
            }
        }

        try {
            assertTrue(serverReady.await(5, TimeUnit.SECONDS))
            val url = "https://127.0.0.1:${serverSocket.localPort}/sub"

            assertThrows(SSLException::class.java) {
                HttpUtil.getUrlContentWithUserAgent(
                    UrlContentRequest(
                        url = url,
                        timeout = 5000,
                        allowInsecureHttps = false
                    )
                )
            }

            val content = HttpUtil.getUrlContentWithUserAgent(
                UrlContentRequest(
                    url = url,
                    timeout = 5000,
                    allowInsecureHttps = true
                )
            )
            assertEquals(responseBody, content)
        } finally {
            serverSocket.close()
            serverThread.join(5000)
        }
    }

    @Test
    fun testSubscriptionItemAllowInsecureHttpsBackwardCompatibility() {
        val legacyJson = """{"remarks":"Legacy","url":"https://1.2.3.4/sub","allowInsecureUrl":false}"""
        val legacyItem = JsonUtil.fromJsonSafe(legacyJson, SubscriptionItem::class.java)
        assertNotNull(legacyItem)
        assertFalse(legacyItem!!.allowInsecureHttps)

        val updated = SubscriptionItem(
            remarks = "IpHttps",
            url = "https://1.2.3.4/sub",
            allowInsecureHttps = true
        )
        val roundTripped = JsonUtil.fromJsonSafe(JsonUtil.toJson(updated), SubscriptionItem::class.java)
        assertNotNull(roundTripped)
        assertTrue(roundTripped!!.allowInsecureHttps)
    }

    private fun generateExpiredSelfSignedKeystore(target: File, password: String) {
        val javaBin = File(System.getProperty("java.home"), "bin")
        val keytool = File(javaBin, "keytool.exe").takeIf { it.exists() } ?: File(javaBin, "keytool")
        val process = ProcessBuilder(
            keytool.absolutePath,
            "-genkeypair",
            "-alias", "test",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-dname", "CN=wrong.example.invalid",
            "-startdate", "-10d",
            "-validity", "1",
            "-storetype", "PKCS12",
            "-keystore", target.absolutePath,
            "-storepass", password,
            "-keypass", password
        ).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        val exitCode = process.waitFor()
        assertEquals(0, exitCode, "keytool failed: $output")
    }
}
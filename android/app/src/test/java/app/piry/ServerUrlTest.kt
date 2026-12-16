package app.piry

import app.piry.ServerUrl.Problem
import app.piry.ServerUrl.Result
import org.junit.Assert.assertEquals
import org.junit.Test

class ServerUrlTest {
    private fun ok(input: String, debug: Boolean = false) =
        (ServerUrl.parse(input, debug) as Result.Valid).url.value

    private fun problem(input: String, debug: Boolean = false) =
        (ServerUrl.parse(input, debug) as Result.Invalid).problem

    @Test fun httpsIsNormalized() {
        assertEquals("https://sync.example.com", ok("  HTTPS://Sync.Example.com/ "))
        assertEquals("https://sync.example.com:8443/piry", ok("https://sync.example.com:8443/piry/"))
    }

    @Test fun plainHttpIsRefusedInReleaseBuildsEvenForLocalhost() {
        assertEquals(Problem.NotHttps, problem("http://sync.example.com"))
        assertEquals(Problem.NotHttps, problem("http://localhost:8787"))
        assertEquals(Problem.NotHttps, problem("http://10.0.2.2:8787"))
    }

    @Test fun debugBuildsAllowHttpOnlyToThisMachineOrTheEmulatorHost() {
        assertEquals("http://10.0.2.2:8787", ok("http://10.0.2.2:8787", debug = true))
        assertEquals("http://localhost:8787", ok("http://LOCALHOST:8787/", debug = true))
        assertEquals("http://127.0.0.1:8787", ok("http://127.0.0.1:8787", debug = true))
        assertEquals(Problem.NotHttps, problem("http://sync.example.com", debug = true))
        assertEquals(Problem.NotHttps, problem("http://10.0.2.3:8787", debug = true))
    }

    @Test fun otherSchemesAndBareHostsAreNotHttps() {
        assertEquals(Problem.NotHttps, problem("sync.example.com"))
        assertEquals(Problem.NotHttps, problem("ftp://sync.example.com"))
        assertEquals(Problem.NotHttps, problem("ws://sync.example.com"))
    }

    @Test fun credentialsQueriesAndBrokenAddressesAreRefused() {
        assertEquals(Problem.Empty, problem("   "))
        assertEquals(Problem.Empty, problem("https://"))
        assertEquals(Problem.Malformed, problem("https://user:pw@sync.example.com"))
        assertEquals(Problem.Malformed, problem("https://sync.example.com/?a=1"))
        assertEquals(Problem.Malformed, problem("https://sync.example.com/#x"))
        assertEquals(Problem.Malformed, problem("https://sync example.com"))
        assertEquals(Problem.Malformed, problem("https:///path"))
    }
}

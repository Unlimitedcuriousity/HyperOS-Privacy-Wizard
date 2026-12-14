package io.github.hyperos.privacywizard

import io.github.hyperos.privacywizard.core.HostsHelper
import io.github.hyperos.privacywizard.core.PrivacySpecs
import io.github.hyperos.privacywizard.core.UidSafetyGuard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivacySafetyTest {

    @Test
    fun uidSafetyGuard_rejectsSystemAndUid1000AcrossAllUsers() {
        assertFalse(UidSafetyGuard.isSafeToBlockUid(0))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(1000))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(2000))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(9999))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(99901000)) // User 999 UID 1000
        assertFalse(UidSafetyGuard.isSafeToBlockUid(1001000))  // User 10 UID 1000
        assertFalse(UidSafetyGuard.isSafeToBlockUid(99902000))

        assertTrue(UidSafetyGuard.isSafeToBlockUid(10100))
        assertTrue(UidSafetyGuard.isSafeToBlockUid(10135))
        assertTrue(UidSafetyGuard.isSafeToBlockUid(99910262))
    }

    @Test
    fun parsePmUidOutput_handlesUser0AndUser999Normalization() {
        val rawU0 = """
            package:com.miui.securitycenter uid:1000
            package:com.miui.packageinstaller uid:10135
            package:com.baidu.input_mi uid:10262
        """.trimIndent()
        val map0 = UidSafetyGuard.parsePmUidOutput(rawU0, userId = 0)
        assertEquals(1000, map0["com.miui.securitycenter"])
        assertEquals(10135, map0["com.miui.packageinstaller"])
        assertEquals(10262, map0["com.baidu.input_mi"])

        // Some Android versions print bare appId under --user 999, others print full 99910262
        val rawU999 = """
            package:com.baidu.input_mi uid:10262
            package:com.iflytek.inputmethod.miui uid:99910292
        """.trimIndent()
        val map9 = UidSafetyGuard.parsePmUidOutput(rawU999, userId = 999)
        assertEquals(99910262, map9["com.baidu.input_mi"])
        assertEquals(99910292, map9["com.iflytek.inputmethod.miui"])
    }

    @Test
    fun mergeAfwallPrefsXml_preservesExistingAndStripsUid1000() {
        val initial = """
            <?xml version='1.0' encoding='utf-8' standalone='yes' ?>
            <map>
                <string name="BlockMode">whitelist</string>
                <string name="AllowedPKGWifi_UIDS">1000|10550</string>
                <boolean name="enableIPv6" value="false" />
            </map>
        """.trimIndent()

        val merged = UidSafetyGuard.mergeAfwallPrefsXml(initial, listOf(1000, 10135, 10164, 99910262))
        assertEquals("blacklist", UidSafetyGuard.extractXmlString(merged, "BlockMode"))
        assertEquals("10135|10164|10550|99910262", UidSafetyGuard.extractXmlString(merged, "AllowedPKGWifi_UIDS"))
        assertEquals("10135|10164|99910262", UidSafetyGuard.extractXmlString(merged, "AllowedPKGVPN_UIDS"))
        assertTrue(merged.contains("""<boolean name="enableIPv6" value="true" />"""))
        assertTrue(merged.contains("""<boolean name="activeRules" value="true" />"""))
        assertFalse(UidSafetyGuard.extractXmlString(merged, "AllowedPKGWifi_UIDS")!!.split('|').contains("1000"))
    }

    @Test
    fun hostsHelper_detectsMissingAndProtectedDomainsAccurately() {
        val sampleHosts = """
            127.0.0.1 localhost
            127.0.0.1 flash.sec.miui.com
            0.0.0.0   tmfsdk.m.qq.com # comment
            127.0.0.1 api.io.mi.com
        """.trimIndent()

        val missing = HostsHelper.findMissingDomains(sampleHosts)
        assertEquals(5, missing.size)
        assertFalse("flash.sec.miui.com" in missing)
        assertFalse("tmfsdk.m.qq.com" in missing)
        assertTrue("dm.wo.com.cn" in missing)

        val blockedProtected = HostsHelper.findBlockedProtectedDomains(sampleHosts)
        assertEquals(listOf("api.io.mi.com"), blockedProtected)
    }

    @Test
    fun restoreScript_usesLfOnlyAndReferencesGenericPaths() {
        val script = HostsHelper.buildGenericRestoreScript()
        assertFalse(script.contains("\r\n"))
        assertTrue(script.startsWith("#!/system/bin/sh\n"))
        assertTrue(script.contains(PrivacySpecs.HOSTS_SRC))
        assertTrue(script.contains("uid-owner 1000"))
    }
}

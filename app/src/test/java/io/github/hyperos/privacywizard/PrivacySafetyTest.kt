package io.github.hyperos.privacywizard

import io.github.hyperos.privacywizard.core.HostsHelper
import io.github.hyperos.privacywizard.core.PrivacySpecs
import io.github.hyperos.privacywizard.core.UidSafetyGuard
import io.github.hyperos.privacywizard.core.XmlMergeOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
    fun parsePmUidOutput_handlesNormalizationAndRejectsCrossUserUid() {
        val rawU0 = """
            package:com.miui.securitycenter uid:1000
            package:com.miui.packageinstaller uid:10135
            package:com.baidu.input_mi uid:10262
            package:com.foreign.user uid:10010262
        """.trimIndent()
        val map0 = UidSafetyGuard.parsePmUidOutput(rawU0, userId = 0)
        assertEquals(1000, map0["com.miui.securitycenter"])
        assertEquals(10135, map0["com.miui.packageinstaller"])
        assertEquals(10262, map0["com.baidu.input_mi"])
        assertNull(map0["com.foreign.user"]) // Cross-user UID must be rejected!

        val rawU999 = """
            package:com.baidu.input_mi uid:10262
            package:com.iflytek.inputmethod.miui uid:99910292
            package:com.wrong.user uid:10010262
        """.trimIndent()
        val map9 = UidSafetyGuard.parsePmUidOutput(rawU999, userId = 999)
        assertEquals(99910262, map9["com.baidu.input_mi"])
        assertEquals(99910292, map9["com.iflytek.inputmethod.miui"])
        assertNull(map9["com.wrong.user"]) // Belongs to user 100, NOT user 999!
    }

    @Test
    fun findSharedUidConflicts_catchesUnselectedPeerApp() {
        val allMap = mapOf(
            "com.miui.packageinstaller" to 10135,
            "com.shared.critical" to 10135,
            "com.baidu.input_mi" to 10262
        )
        val conflicts = UidSafetyGuard.findSharedUidConflicts(
            setOf("com.miui.packageinstaller", "com.baidu.input_mi"),
            allMap
        )
        assertEquals(listOf("com.shared.critical"), conflicts[10135])
        assertNull(conflicts[10262])
    }

    @Test
    fun mergeAfwallProfileXml_refusesWhitelistInversion() {
        val whitelistXml = """
            <?xml version='1.0' encoding='utf-8' standalone='yes' ?>
            <map>
                <string name="BlockMode">whitelist</string>
                <string name="AllowedPKGWifi_UIDS">10550</string>
                <string name="AllowedPKGTether_UIDS">1000</string>
            </map>
        """.trimIndent()

        val outcome = UidSafetyGuard.mergeAfwallProfileXml(whitelistXml, listOf(10135))
        assertTrue(outcome is XmlMergeOutcome.Refused)
    }

    @Test
    fun mergeAfwallProfileXml_rejectsMalformedXml() {
        val broken = "<map><string name=\"AllowedPKGWifi_UIDS\">10550</string>"
        val outcome = UidSafetyGuard.mergeAfwallProfileXml(broken, listOf(10135))
        assertTrue(outcome is XmlMergeOutcome.Refused)
    }

    @Test
    fun mergeAfwallProfileXml_handlesEntitiesTwoSpaceSelfClosingAndStripsTetherUid1000() {
        val entityXml = """
            <?xml version='1.0' encoding='utf-8' standalone='yes' ?>
            <map>
                <string name="BlockMode">blacklist</string>
                <string name="AllowedPKGWifi_UIDS">10550&#124;10551</string>
                <string name="AllowedPKGTether_UIDS">1000|10552</string>
            </map>
        """.trimIndent()

        val outcome = UidSafetyGuard.mergeAfwallProfileXml(entityXml, listOf(1000, 10135, 99910262))
        assertTrue(outcome is XmlMergeOutcome.Success)
        val merged = (outcome as XmlMergeOutcome.Success).xml
        val inspected = UidSafetyGuard.inspectAfwallProfileXml(merged).getOrThrow()
        assertEquals("blacklist", inspected.blockMode)
        assertEquals(setOf(10135, 10550, 10551, 99910262), inspected.blockedWifiUids)
        assertEquals(setOf(10552), inspected.allUidKeyValues["AllowedPKGTether_UIDS"])
        assertTrue(inspected.protectedUidsFound.isEmpty())
        // Must NOT write global preference booleans into AFWallPrefs.xml (P1-01)
        assertFalse(merged.contains("enableIPv6"))

        // Verify two-space self-closing <map  /> parses cleanly
        val selfClosing = UidSafetyGuard.mergeAfwallProfileXml("<map  />", listOf(10135))
        assertTrue(selfClosing is XmlMergeOutcome.Success)

        // Verify idempotency on repeat merge
        val second = UidSafetyGuard.mergeAfwallProfileXml(merged, listOf(10135, 99910262))
        assertTrue(second is XmlMergeOutcome.Success)
        assertEquals(merged, (second as XmlMergeOutcome.Success).xml)
    }

    @Test
    fun mergeAfwallGlobalPrefsXml_writesAllFiveSwitchesCleanly() {
        val existing = """
            <?xml version='1.0' encoding='utf-8' standalone='yes' ?>
            <map>
                <boolean name="enableIPv6" value="false" />
                <string name="theme">dark</string>
            </map>
        """.trimIndent()
        val outcome = UidSafetyGuard.mergeAfwallGlobalPrefsXml(existing)
        assertTrue(outcome is XmlMergeOutcome.Success)
        val xml = (outcome as XmlMergeOutcome.Success).xml
        assertTrue(xml.contains("""name="enableIPv6" value="true""""))
        assertTrue(xml.contains("""name="enableVPN" value="true""""))
        assertTrue(xml.contains("""name="enableLAN" value="true""""))
        assertTrue(xml.contains("""name="enableRoam" value="true""""))
        assertTrue(xml.contains("""name="activeRules" value="true""""))
        assertTrue(xml.contains("dark"))
    }

    @Test
    fun hostsHelper_ignoresCommentsAndNonBlockingAddressesAndAppendsCleanly() {
        val sampleHosts = """
            127.0.0.1 localhost
            # 127.0.0.1 flash.sec.miui.com
            1.2.3.4 diag.intl.miui.com
            1.2.3.4 api.io.mi.com
            0.0.0.0   tmfsdk.m.qq.com # active block
            127.0.0.1 account.xiaomi.com
        """.trimIndent() // intentionally no trailing newline

        val missing = HostsHelper.findMissingDomains(sampleHosts)
        assertTrue("flash.sec.miui.com" in missing)     // commented -> still missing!
        assertTrue("diag.intl.miui.com" in missing)     // mapped to 1.2.3.4 -> NOT blocked!
        assertFalse("tmfsdk.m.qq.com" in missing)       // mapped to 0.0.0.0 -> blocked!

        val blockedProtected = HostsHelper.findBlockedProtectedDomains(sampleHosts)
        assertEquals(listOf("account.xiaomi.com"), blockedProtected) // api.io.mi.com on 1.2.3.4 is NOT blocked!

        val (updated, added) = HostsHelper.appendMissingBlockingLines(sampleHosts)
        assertEquals(6, added.size)
        assertTrue(HostsHelper.findMissingDomains(updated).isEmpty())
        assertTrue(updated.contains("127.0.0.1 account.xiaomi.com\n127.0.0.1 flash.sec.miui.com\n"))
    }

    @Test
    fun restoreScript_hasStrictSafetyGuarantees() {
        val script = HostsHelper.buildGenericRestoreScript()
        assertFalse(script.contains("\r\n"))
        assertTrue(script.startsWith("#!/system/bin/sh\n"))
        assertTrue(script.contains(PrivacySpecs.HOSTS_SRC))
        assertTrue(script.contains("/proc/self/mountinfo"))
        assertTrue(script.contains("uid-owner 1000"))
        // P0-04: no blind replay of third-party rules*.restore
        assertFalse(script.contains("iptables-restore"))
        assertFalse(script.contains("ip6tables-restore"))
        // P0-05: no external network probe
        assertFalse(script.contains("ping "))
        // P1-11: no silent wireless debugging weakenings
        assertFalse(script.contains("adb_wifi_enabled"))
        assertFalse(script.contains("adb_allowed_connection_time"))
    }
}

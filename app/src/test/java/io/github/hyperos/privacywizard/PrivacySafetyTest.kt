package io.github.hyperos.privacywizard

import io.github.hyperos.privacywizard.core.FirewallRuleParser
import io.github.hyperos.privacywizard.core.HostsHelper
import io.github.hyperos.privacywizard.core.ShellResult
import io.github.hyperos.privacywizard.core.ShellRunner
import io.github.hyperos.privacywizard.core.SnapshotCodec
import io.github.hyperos.privacywizard.core.UidSafetyGuard
import io.github.hyperos.privacywizard.core.XmlMergeOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class PrivacySafetyTest {

    @Test
    fun uidSafetyGuard_rejectsSystemAndUid1000AcrossAllUsers() {
        assertFalse(UidSafetyGuard.isSafeToBlockUid(0))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(1000))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(2000))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(9999))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(1001000))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(99901000))
        assertFalse(UidSafetyGuard.isSafeToBlockUid(99902000))

        assertTrue(UidSafetyGuard.isSafeToBlockUid(10100))
        assertTrue(UidSafetyGuard.isSafeToBlockUid(10135))
        assertTrue(UidSafetyGuard.isSafeToBlockUid(99910262))

        val filtered = UidSafetyGuard.filterSafeUids(listOf(0, 1000, 99901000, 10135, 10100, 10135))
        assertEquals(listOf(10100, 10135), filtered)
    }

    @Test
    fun parsePmUidOutputStrict_catchesDuplicatesMalformedAndCrossUserUid() {
        val sample = """
            package:com.miui.packageinstaller uid:10135
            package:com.miui.securitycenter uid:1000
            package:com.miui.analytics uid:99910262
            package:com.dup.app uid:10550
            package:com.dup.app uid:10551
            garbage non-package line
        """.trimIndent()

        val u0 = UidSafetyGuard.parsePmUidOutputStrict(sample, userId = 0)
        assertFalse(u0.isClean)
        assertEquals(10135, u0.pkgToUid["com.miui.packageinstaller"])
        assertEquals(setOf(10550, 10551), u0.duplicateConflicts["com.dup.app"])
        // Cross-user UID 99910262 and garbage line are both rejected into malformedLines
        assertEquals(2, u0.malformedLines.size)

        val cleanU9 = UidSafetyGuard.parsePmUidOutputStrict("package:com.miui.analytics uid:10262\n", userId = 999)
        assertTrue(cleanU9.isClean)
        assertEquals(99910262, cleanU9.pkgToUid["com.miui.analytics"])
    }

    @Test
    fun findSharedUidConflicts_catchesUnselectedPeerApp() {
        val all = mapOf(
            "com.miui.guardprovider" to 10164,
            "com.miui.packageinstaller" to 10135,
            "com.oem.shared.peer" to 10135
        )
        val conflicts = UidSafetyGuard.findSharedUidConflicts(
            selectedPackages = setOf("com.miui.packageinstaller", "com.miui.guardprovider"),
            allPkgToUid = all
        )
        assertEquals(mapOf(10135 to listOf("com.oem.shared.peer")), conflicts)
    }

    @Test
    fun mergeAfwallProfileXml_refusesAllAmbiguousOrUnsafeBlockModes() {
        // 1. Explicit whitelist
        val whitelistXml = """
            <?xml version='1.0' encoding='utf-8' standalone='yes' ?>
            <map>
                <string name="BlockMode">whitelist</string>
                <string name="AllowedPKGWifi_UIDS">10550|10551</string>
            </map>
        """.trimIndent()
        assertTrue(UidSafetyGuard.mergeAfwallProfileXml(whitelistXml, listOf(10135)) is XmlMergeOutcome.Refused)

        // 2. Missing BlockMode on non-empty map (AFWall+ defaults missing BlockMode to whitelist! B03)
        val missingModeXml = """
            <map>
                <string name="AllowedPKGWifi_UIDS">10550</string>
            </map>
        """.trimIndent()
        assertTrue(UidSafetyGuard.mergeAfwallProfileXml(missingModeXml, listOf(10135)) is XmlMergeOutcome.Refused)

        // 3. Blank BlockMode
        val blankModeXml = """<map><string name="BlockMode">   </string></map>"""
        assertTrue(UidSafetyGuard.mergeAfwallProfileXml(blankModeXml, listOf(10135)) is XmlMergeOutcome.Refused)

        // 4. Wrong tag type for BlockMode
        val wrongTypeXml = """<map><boolean name="BlockMode" value="true" /></map>"""
        assertTrue(UidSafetyGuard.mergeAfwallProfileXml(wrongTypeXml, listOf(10135)) is XmlMergeOutcome.Refused)

        // 5. Duplicate BlockMode entries (blacklist + whitelist)
        val dupModeXml = """
            <map>
                <string name="BlockMode">blacklist</string>
                <string name="BlockMode">whitelist</string>
            </map>
        """.trimIndent()
        assertTrue(UidSafetyGuard.mergeAfwallProfileXml(dupModeXml, listOf(10135)) is XmlMergeOutcome.Refused)

        // 6. Malformed XML & DTD injection (L01)
        assertTrue(UidSafetyGuard.mergeAfwallProfileXml("<map><string name=\"BlockMode\">blacklist", listOf(10135)) is XmlMergeOutcome.Refused)
        val dtdXml = """<!DOCTYPE map [<!ENTITY x "y">]><map><string name="BlockMode">blacklist</string></map>"""
        assertTrue(UidSafetyGuard.mergeAfwallProfileXml(dtdXml, listOf(10135)) is XmlMergeOutcome.Refused)
    }

    @Test
    fun mergeAfwallProfileXml_handlesEntitiesSelfClosingStripsTetherUid1000AndIsIdempotent() {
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
        assertFalse(merged.contains("enableIPv6"))

        // Empty self-closing <map  /> is demonstrably empty and allowed to initialize blacklist
        val selfClosing = UidSafetyGuard.mergeAfwallProfileXml("<map  />", listOf(10135))
        assertTrue(selfClosing is XmlMergeOutcome.Success)

        // Byte-for-byte idempotent on repeat merge
        val second = UidSafetyGuard.mergeAfwallProfileXml(merged, listOf(10135, 99910262))
        assertTrue(second is XmlMergeOutcome.Success)
        assertEquals(merged, (second as XmlMergeOutcome.Success).xml)
    }

    @Test
    fun mergeAfwallGlobalPrefsXml_writesFiveSwitchesAndRefusesMultiProfile() {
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

        // Multi-profile enabled must be refused (H02)
        val multiProfile = """<map><boolean name="enableMultiProfile" value="true" /></map>"""
        assertTrue(UidSafetyGuard.mergeAfwallGlobalPrefsXml(multiProfile) is XmlMergeOutcome.Refused)
    }

    @Test
    fun firewallRuleParser_handlesDirectAndConditionalHooksRangesAndIgnoresAcceptRules() {
        // Direct unconditional hook + clean user UIDs + unrelated ACCEPT on UID 1000
        val cleanRules = """
            -P OUTPUT ACCEPT
            -A OUTPUT -j afwall
            -A afwall -j afwall-wifi
            -A afwall-wifi -m owner --uid-owner 10135 -j afwall-reject
            -A afwall-wifi -m owner --uid-owner 10164 -j REJECT
            -A other -m owner --uid-owner 1000 -j ACCEPT
        """.trimIndent()
        val parsed = FirewallRuleParser.parseRules(cleanRules)
        assertTrue(parsed.hasOutputHook)
        assertEquals(3, parsed.afwallChainRuleCount)
        assertTrue(parsed.isUidBlocked(10135))
        assertTrue(parsed.isUidBlocked(10164))
        assertFalse(parsed.isUidBlocked(10999))
        assertTrue(parsed.protectedUidViolations.isEmpty())

        // Conditional hook + multi-user UID 1001000 + range 999-1001 must ALL be caught (H03)
        val unsafeRules = """
            -A OUTPUT -o wlan0 -j afwall
            -A afwall-wifi -m owner --uid-owner 1001000 -j REJECT
            -A afwall-3g -m owner --uid-owner 999-1001 -j DROP
            -A afwallfoo -m owner --uid-owner 10135 -j DROP
        """.trimIndent()
        val unsafe = FirewallRuleParser.parseRules(unsafeRules)
        assertTrue(unsafe.hasOutputHook)
        assertEquals(2, unsafe.afwallChainRuleCount) // ignores `afwallfoo`
        assertEquals(2, unsafe.protectedUidViolations.size)
        assertTrue(FirewallRuleParser.uidSpecOverlapsProtected("1000"))
        assertTrue(FirewallRuleParser.uidSpecOverlapsProtected("1001000"))
        assertTrue(FirewallRuleParser.uidSpecOverlapsProtected("99901000"))
        assertTrue(FirewallRuleParser.uidSpecOverlapsProtected("999-1001"))
        assertTrue(FirewallRuleParser.uidSpecOverlapsProtected("10500-100500"))
        assertFalse(FirewallRuleParser.uidSpecOverlapsProtected("10100-10200"))
    }

    @Test
    fun hostsHelper_detectsConflictingNonBlockingMappingsCommentsAndProtectedBlocks() {
        val sampleHosts = """
            127.0.0.1 localhost
            # 127.0.0.1 flash.sec.miui.com
            1.2.3.4 diag.intl.miui.com
            127.0.0.1 diag.intl.miui.com
            0.0.0.0   tmfsdk.m.qq.com # active block
            127.0.0.1 account.xiaomi.com
        """.trimIndent()

        val analysis = HostsHelper.analyzeHosts(sampleHosts)
        assertFalse(analysis.isClean)
        assertTrue("flash.sec.miui.com" in analysis.missingDomains)
        // Even though 127.0.0.1 diag.intl.miui.com exists, 1.2.3.4 conflicts (H05)!
        assertEquals(setOf("1.2.3.4"), analysis.conflictingDomains["diag.intl.miui.com"])
        assertFalse("tmfsdk.m.qq.com" in analysis.missingDomains)
        assertEquals(listOf("account.xiaomi.com"), analysis.blockedProtectedDomains)

        val (updated, added) = HostsHelper.appendMissingBlockingLines(sampleHosts)
        assertTrue("flash.sec.miui.com" in added)
        assertTrue(updated.contains("127.0.0.1 account.xiaomi.com\n127.0.0.1 flash.sec.miui.com\n"))
    }

    @Test
    fun shellRunner_detectsExactTruncationOnPartialChunkAndFailsIsSuccess() {
        val large = "A".repeat(ShellRunner.MAX_RETAINED_CHARS + 12345)
        val outcome = ShellRunner.drainInputStream(ByteArrayInputStream(large.toByteArray(Charsets.UTF_8)))
        assertEquals(ShellRunner.MAX_RETAINED_CHARS, outcome.text.length)
        assertTrue(outcome.truncated)
        assertEquals(null, outcome.error)

        // Exact boundary partial chunk inside 4096-byte buffer must also set truncated=true (H09)
        val partial = "B".repeat(500)
        val partialOutcome = ShellRunner.drainInputStream(ByteArrayInputStream(partial.toByteArray(Charsets.UTF_8)), maxRetainedChars = 100)
        assertEquals(100, partialOutcome.text.length)
        assertTrue(partialOutcome.truncated)

        // Truncated ShellResult must NEVER pass isSuccess (B01)
        val res = ShellResult(exitCode = 0, stdout = outcome.text, stderr = "", truncated = true)
        assertFalse(res.isSuccess)
        assertTrue(res.exitZeroAllowTruncated)
    }

    @Test
    fun snapshotCodec_enforcesVersionAllowlistAndRejectsCorruptOrArbitraryKeys() {
        val valid = mapOf(
            "pkg.u0.com.miui.analytics" to "enabled",
            "set.secure:auto_download" to "1",
            "set.global:wifi_scan_always_enabled" to "__NULL__",
            "afwall.modified" to "1",
            "afwall.prof_had_original" to "1",
            "afwall.prof_orig_sha" to "a".repeat(64)
        )
        val encoded = SnapshotCodec.encode(valid).getOrThrow()
        assertTrue(encoded.startsWith("VERSION=2\n"))
        val decoded = SnapshotCodec.decodeStrict(encoded).getOrThrow()
        assertEquals(valid, decoded)

        // Reject unknown package or arbitrary setting key (B09)
        assertTrue(SnapshotCodec.encode(mapOf("pkg.u0.com.random.app" to "enabled")).isFailure)
        assertTrue(SnapshotCodec.encode(mapOf("set.global:adb_enabled" to "0")).isFailure)
        // Reject missing VERSION header, duplicate keys, and corrupt hex
        assertTrue(SnapshotCodec.decodeStrict("pkg.u0.com.miui.analytics=656e61626c6564").isFailure)
        assertTrue(SnapshotCodec.decodeStrict("VERSION=2\nafwall.modified=31\nafwall.modified=31\n").isFailure)
        assertTrue(SnapshotCodec.decodeStrict("VERSION=2\nafwall.modified=ZZZZ\n").isFailure)
    }

    @Test
    fun restoreScript_hasStrictSafetyGuaranteesAndTxGate() {
        val script = HostsHelper.buildGenericRestoreScript()
        assertTrue(script.startsWith("#!/system/bin/sh"))
        assertFalse(script.contains("iptables-restore"))
        assertFalse(script.contains("ip6tables-restore"))
        assertFalse(script.contains("adb_wifi_enabled"))
        assertFalse(script.contains("adb_allowed_connection_time"))
        assertFalse(script.contains("ping "))
        assertTrue(script.contains("/proc/self/mountinfo"))
        assertTrue(script.contains("afwall_tx.meta"))
        assertTrue(script.contains("BOOT_ID"))
        assertTrue(script.contains("MOUNT_ID"))
        assertTrue(script.contains("overlaps_prot"))
    }
}

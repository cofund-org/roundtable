package org.roundtable

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class RoundtablePaymentRecipientTest {
    private val taproot = "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47zagq"
    private val segwit = "tb1q28cqm0r74lwvfk4zf0x5caspw47mqn3e9q3jde"
    private val legacy = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"

    @Test fun anAddressOnItsOwnIsLeftAlone() {
        for (address in listOf(taproot, segwit, legacy, taproot.uppercase(), "bc1pfeessrawgf"))
            assertEquals(address, paymentRecipientText(address))
    }

    @Test fun whatComesAlongWithACopiedAddressIsDropped() {
        // A row selected on the Mutinynet explorer: the address, a line break, a direction mark,
        // the amount and a tab.
        assertEquals(taproot, paymentRecipientText("$taproot\n‎0.00010000 sBTC\t\n"))
        assertEquals(taproot, paymentRecipientText("  $taproot \n"))
        assertEquals(taproot, paymentRecipientText("﻿$taproot​"))
        assertEquals(taproot, paymentRecipientText("Send to: $taproot (Riley)"))
        assertEquals(legacy, paymentRecipientText("$legacy\n0.5 BTC"))
    }

    @Test fun aLinkIsReducedToItsAddress() {
        assertEquals(taproot, paymentRecipientText("bitcoin:$taproot?amount=0.0001&label=rent"))
        assertEquals(taproot.uppercase(), paymentRecipientText("BITCOIN:${taproot.uppercase()}"))
        // Nothing follows the scheme yet: a person is still typing.
        assertEquals("bitcoin:", paymentRecipientText("bitcoin:"))
    }

    @Test fun anAddressInPiecesIsJoinedAndOnePastedTwiceIsKeptOnce() {
        assertEquals(taproot, paymentRecipientText(taproot.chunked(4).joinToString(" ")))
        assertEquals(taproot, paymentRecipientText(taproot.take(30) + "\n" + taproot.drop(30)))
        assertEquals(taproot, paymentRecipientText(taproot + taproot))
        assertEquals(taproot, paymentRecipientText("$taproot $taproot"))
    }

    @Test fun textWithNoAddressInItKeepsItsWords() {
        assertEquals("", paymentRecipientText(" \n"))
        assertEquals("tb1pza", paymentRecipientText("tb1pza"))
        assertEquals("pay Riley back", paymentRecipientText(" pay  Riley\nback "))
        // Two different addresses: which one was meant is the person's to say.
        assertEquals("$taproot $segwit", paymentRecipientText("$taproot\n$segwit"))
    }

    @Test fun cleaningTwiceChangesNothing() {
        for (text in listOf("$taproot\n‎0.00010000 sBTC\t\n", "pay  Riley back", "bitcoin:$taproot?amount=1", taproot + taproot))
            assertEquals(paymentRecipientText(text), paymentRecipientText(paymentRecipientText(text)))
    }

    @Test fun aPastedNumberIsReducedToItsDigits() {
        for ((text, number) in listOf("1000" to "1000", " 1000\n" to "1000", "1,000" to "1000", "12,345,678" to "12345678",
            "1'000" to "1000", "1_000" to "1000", "1 000" to "1000", "1,000 sats" to "1000", "250sat" to "250",
            "\u200e3000 sats\t" to "3000", "2 sat/vB" to "2", "007" to "007", "" to ""))
            assertEquals(number, paymentNumberText(text), text)
        // Not whole numbers of sats: left for the form to refuse, never guessed at.
        for (text in listOf("0.001", "1.000", "1,00", "1,0000", ",000", "1,000.50", "0.0001BTC", "sats", "abc", "-5", "1e3", "١٠٠"))
            assertEquals(text, paymentNumberText(text), text)
        // While a person is still typing a grouped number it is left alone.
        assertEquals("1,", paymentNumberText("1,"))
        assertEquals("1,00", paymentNumberText("1,00"))
    }

    @Test fun editingTheFormTidiesEveryFieldTheSameWayForThePageAndTheHost() {
        val edited = RoundtableWalletUiState().editActiveSendDraft(
            RoundtableSendDraft(recipient = "$taproot\n\u200e0.00010000 sBTC\t\n", amount = "1,000 sats", feeRate = " 2 "))
        assertEquals(RoundtableSendDraft(recipient = taproot, amount = "1000", feeRate = "2"), edited.activeSendDraft)
        // The page shows an edit through the same function the host applies it with.
        val shown = RoundtableTypedState().typed(RoundtableAction.EditSendDraft("wallet", RoundtableSendDraft(recipient = taproot + taproot, amount = "5 000")))
        assertEquals(RoundtableSendDraft(recipient = taproot, amount = "5000"), shown?.walletUiState?.activeSendDraft)
    }

    @Test fun whatIsWrongWithATextIsSaidWhereItsShapeShowsIt() {
        assertEquals("That is more than an address. Enter the address on its own.", paymentRecipientProblem("$taproot $segwit"))
        assertEquals("This has 55 characters. An address that starts “tb1” has 42 or 62, so part of it may be missing or repeated.",
            paymentRecipientProblem("tb1pzawgzcnhnl7usu87d995h8dfpsur8n8zhk5u7yvpt664f3d26cg"))
        assertEquals("“b” is not a character this kind of address uses. Check it against the original.",
            paymentRecipientProblem(taproot.dropLast(1) + "b"))
        assertEquals("An address is all lower case or all upper case, never a mix. Check it against the original.",
            paymentRecipientProblem("TB1P" + taproot.drop(4)))
        // The right shape, so the only thing left to be wrong is a character.
        assertEquals("This address does not add up: at least one of its characters is wrong. Copy it again from where it came from.",
            paymentRecipientProblem(taproot.dropLast(1) + "p"))
        assertEquals("This address does not add up: at least one of its characters is wrong. Copy it again from where it came from.",
            paymentRecipientProblem(legacy.dropLast(1) + "1"))
        assertEquals("A character in this is not one an address uses. Check it against the original.",
            paymentRecipientProblem("tb1q\ud83d\ude42" + segwit.drop(4)))
        assertNull(paymentRecipientProblem("not-an-address"))
        assertNull(paymentRecipientProblem("pay Riley back"))
        assertNull(paymentRecipientProblem(legacy.dropLast(10)))
    }

    @Test fun somethingThatIsNotAnAddressAtAllIsCalledWhatItIs() {
        val lightning = "That is a Lightning payment request. This wallet pays Bitcoin addresses."
        assertEquals(lightning, paymentRecipientProblem("lntbs10u1p5examplepp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu"))
        assertEquals(lightning, paymentRecipientProblem("LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEF"))
        assertEquals(lightning, paymentRecipientProblem("lightning:lnbc1"))
        assertEquals("That is a Lightning or email address. This wallet pays Bitcoin addresses.", paymentRecipientProblem("riley@example.com"))
        assertEquals("That is an extended public key, which makes many addresses. Enter one address.",
            paymentRecipientProblem("tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp"))
        assertEquals("That is a Nostr key, not a Bitcoin address.", paymentRecipientProblem("npub1sn0wdenkukak0d9dfczzeacvhkrgz92ak56egt7vdgzn8pv2wfqqhrjdv9"))
        assertEquals("That is a transaction ID or a key, not an address.", paymentRecipientProblem("9fa20b11c0ffee00112233445566778899aabbccddeeff00112233446899db7a"))
        assertEquals("That is a silent payment address, which this wallet cannot pay yet. Enter an ordinary address.",
            paymentRecipientProblem("tsp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv"))
        // None of these names is given to a real address.
        for (address in listOf(taproot, segwit, legacy, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")) {
            assertEquals(address, paymentRecipientText(address))
            assertNull(paymentRecipientProblem(address).takeIf { it?.startsWith("That is") == true })
        }
    }

    @Test fun anAddressForAnotherNetworkIsSaidToBeOne() {
        assertEquals("That is a mainnet address.", paymentRecipientNetwork("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"))
        assertEquals("That is a mainnet address.", paymentRecipientNetwork("BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ"))
        assertEquals("That is a mainnet address.", paymentRecipientNetwork("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"))
        assertEquals("That is a mainnet address.", paymentRecipientNetwork("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"))
        assertEquals("That is a regtest address.", paymentRecipientNetwork("bcrt1qg80utuufapqavkkclln34y57dmlkl9a2e0xu4e"))
        assertEquals("That is a test network address.", paymentRecipientNetwork(taproot))
        assertEquals("That is a test network address.", paymentRecipientNetwork(legacy))
        assertNull(paymentRecipientNetwork("pay Riley back"))
    }

    @Test fun anAmountWrittenInBitcoinIsAnsweredInSats() {
        assertEquals("Amounts here are in sats. 0.0001 BTC is 10,000 sats.", paymentAmountInBitcoin("0.0001"))
        assertEquals("Amounts here are in sats. 1.5 BTC is 150,000,000 sats.", paymentAmountInBitcoin("1.5"))
        assertEquals("Amounts here are in sats. .00000546 BTC is 546 sats.", paymentAmountInBitcoin(".00000546"))
        assertEquals("Amounts here are in sats. 21000000.0 BTC is 2,100,000,000,000,000 sats.", paymentAmountInBitcoin("21000000.0"))
        for (text in listOf("1000", "0.0", "0.000000001", "1.2.3", "1,5", "abc", "1.", "", "1e-4"))
            assertNull(paymentAmountInBitcoin(text), text)
    }
}

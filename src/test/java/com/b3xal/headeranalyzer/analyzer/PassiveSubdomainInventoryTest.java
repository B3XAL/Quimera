package com.b3xal.headeranalyzer.analyzer;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PassiveSubdomainInventoryTest {
    private static final String PAGE = "https://example.test/page";

    @Test
    void nestedUrlsInRefererAndRelativeLocationAreNotDestinations() {
        var inventory = new PassiveSubdomainInventory();
        inventory.observe(PAGE,
                Map.of("referer", "https://docs.example.test/catalog?next=//nested.example.test/items"),
                Map.of("location", "/redirect?next=https://parameter.example.test/"), null);

        assertEquals(Set.of("example.test", "docs.example.test"), inventory.hosts());
    }

    @Test
    void singleTargetHeadersKeepTheirActualHosts() {
        var inventory = new PassiveSubdomainInventory();
        inventory.observe(PAGE, Map.of(), Map.of(
                "Location", "//stock.example.test/details?next=//nested.example.test/",
                "Content-Location", "https://assets.example.test/current",
                "Refresh", "0; URL='http://refresh.example.test/current'"), null);

        assertEquals(Set.of("example.test", "stock.example.test", "assets.example.test",
                "refresh.example.test"), inventory.hosts());
    }

    @Test
    void linkParametersAreNotTargetsEvenWhenTheyContainCommasAndAngleBrackets() {
        var inventory = new PassiveSubdomainInventory();
        inventory.observe(PAGE, Map.of(), Map.of("Link",
                "<https://cdn.example.test/a>; rel=preload; title=\"Example, <https://label.example.test/>, \\\"quoted\\\"\", "
                        + "<//assets.example.test/b>; rel=preconnect"), null);

        assertEquals(Set.of("example.test", "cdn.example.test", "assets.example.test"), inventory.hosts());
    }

    @Test
    void malformedRefreshTextDoesNotRegisterAHost() {
        var inventory = new PassiveSubdomainInventory();
        inventory.observe(PAGE, Map.of(), Map.of("Refresh", "see https://label.example.test/"), null);

        assertEquals(Set.of("example.test"), inventory.hosts());
    }

    @Test
    void htmlCommentsAndNestedQueryValuesDoNotPopulateTheInventory() {
        var inventory = new PassiveSubdomainInventory();
        inventory.observe(PAGE, Map.of(), Map.of("Content-Type", "Text/HTML; charset=utf-8"), """
                <!-- <a href="https://comment.example.test/">Example</a> -->
                <a href="https://docs.example.test/next?url=//nested.example.test/">Continue</a>
                <a href="/next?url=//relative.example.test/">Continue</a>
                <script src="//stock.example.test/app.js"></script>
                <img src=//images.example.test/logo.png>
                """);

        assertEquals(Set.of("example.test", "docs.example.test", "stock.example.test",
                "images.example.test"), inventory.hosts());
    }
}

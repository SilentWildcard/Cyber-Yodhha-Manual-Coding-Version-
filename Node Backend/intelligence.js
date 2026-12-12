
const axios = require("axios");

// Identify the type of threat indicator
function detectIndicatorType(value) {
    const indicator = value.trim();

    if (/^CVE-\d{4}-\d{4,}$/i.test(indicator)) {
        return "CVE";
    }

    if (/^https?:\/\//i.test(indicator)) {
        return "URL";
    }

    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(indicator)) {
        return "IP";
    }

    if (/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(indicator)) {
        return "DOMAIN";
    }

    return "UNKNOWN";
}

// Retrieve public CVE intelligence from NIST NVD
async function lookupCVE(cveId) {
    try {
        const response = await axios.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            {
                params: {
                    cveId: cveId.toUpperCase()
                },
                timeout: 15000
            }
        );

        const vulnerabilities = response.data.vulnerabilities || [];

        if (vulnerabilities.length === 0) {
            return {
                found: false,
                message: "No matching CVE record found."
            };
        }

        const cve = vulnerabilities[0].cve;

        const description = cve.descriptions?.find(
            item => item.lang === "en"
        )?.value || "No description available.";

        const metric =
            cve.metrics?.cvssMetricV40?.[0] ||
            cve.metrics?.cvssMetricV31?.[0] ||
            cve.metrics?.cvssMetricV30?.[0];

        const cvss = metric?.cvssData;

        return {
            found: true,
            source: "NIST National Vulnerability Database",
            sourceUrl: `https://nvd.nist.gov/vuln/detail/${cveId.toUpperCase()}`,
            id: cve.id,
            description,
            published: cve.published,
            lastModified: cve.lastModified,
            severity: cvss?.baseSeverity || "UNKNOWN",
            score: cvss?.baseScore ?? null
        };

    } catch (error) {
        console.error("NVD lookup failed:", error.message);

        return {
            found: false,
            error: "Unable to retrieve CVE intelligence.",
            source: "NIST NVD"
        };
    }
}

// Main intelligence lookup
async function investigateIndicator(value) {
    if (!value || typeof value !== "string") {
        throw new Error("Please provide a valid threat indicator.");
    }

    const indicator = value.trim();
    const type = detectIndicatorType(indicator);

    if (type === "UNKNOWN") {
        throw new Error("Unsupported indicator format.");
    }

    if (type === "CVE") {
        const intelligence = await lookupCVE(indicator);

        return {
            indicator,
            type,
            intelligence
        };
    }

    return {
        indicator,
        type,
        intelligence: {
            found: false,
            message: "This indicator type is recognized. Its public intelligence integrations are not connected yet."
        }
    };
}

module.exports = {
    detectIndicatorType,
    lookupCVE,
    investigateIndicator
};

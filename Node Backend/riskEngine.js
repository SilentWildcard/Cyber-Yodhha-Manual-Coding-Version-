
function calculateRisk(intelligence) {
    let score = 0;
    const reasons = [];

    if (!intelligence || !intelligence.found) {
        return {
            score: null,
            level: "UNKNOWN",
            reasons: ["Insufficient verified intelligence. Risk cannot be determined."]
        };
    }

    // CVSS severity contribution
    const cvss = intelligence.score;

    if (typeof cvss === "number") {
        const contribution = Math.round((cvss / 10) * 60);
        score += contribution;

        reasons.push({
            factor: "CVSS Base Score",
            value: cvss,
            contribution
        });
    }

    // Severity contribution
    const severity = (intelligence.severity || "").toUpperCase();

    const severityWeights = {
        CRITICAL: 25,
        HIGH: 20,
        MEDIUM: 12,
        LOW: 5
    };

    if (severityWeights[severity]) {
        score += severityWeights[severity];

        reasons.push({
            factor: "Severity",
            value: severity,
            contribution: severityWeights[severity]
        });
    }

    score = Math.min(score, 100);

    let level;

    if (score >= 85) level = "CRITICAL";
    else if (score >= 65) level = "HIGH";
    else if (score >= 35) level = "MODERATE";
    else level = "LOW";

    return {
        score,
        level,
        reasons,
        methodology: "CVSS contributes up to 60 points; severity contributes up to 25 points. This is a prototype indicator score, not a confirmed compromise assessment."
    };
}

module.exports = { calculateRisk };

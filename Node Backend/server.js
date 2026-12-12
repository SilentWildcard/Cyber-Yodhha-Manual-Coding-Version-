

const express = require("express");
const cors = require("cors");
require("dotenv").config();

const {
    investigateIndicator
    const { calculateRisk } = require("./riskEngine");
} = require("./intelligence");

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json({ limit: "10kb" }));

// Homepage health check
app.get("/", (req, res) => {
    res.json({
        project: "CYBER YODDHA",
        agent: "CYBERSENTINEL",
        status: "Operational",
        message: "Cyber intelligence backend is running."
    });
});

// Threat intelligence API
app.post("/api/investigate", async (req, res) => {
    try {
        const { indicator } = req.body;

        if (!indicator || typeof indicator !== "string") {
            return res.status(400).json({
                success: false,
                message: "Please provide a valid indicator."
            });
        }

       const result = await investigateIndicator(indicator);

const risk = calculateRisk(result.intelligence);

       return res.json({
    success: true,
    project: "CYBER YODDHA",
    result,
    risk
});

    } catch (error) {
        return res.status(400).json({
            success: false,
            message: error.message
        });
    }
});

// Start server
app.listen(PORT, () => {
    console.log(
        `CYBER YODDHA backend running at http://localhost:${PORT}`
    );
});

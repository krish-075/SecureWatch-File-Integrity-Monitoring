
"use strict";

// Update dashboard statistics
function updateStatistics(stats) {

    const elements = {
        "monitored-files-count": stats.monitored_files,
        "total-events-count": stats.total_events,
        "critical-alerts-count": stats.critical_alerts,
        "high-alerts-count": stats.high_alerts
    };

    for (const [id, value] of Object.entries(elements)) {

        const element = document.getElementById(id);

        if (element) {
            element.textContent = value;
        }
    }
}


// Safely create table cells
function createCell(value) {

    const cell = document.createElement("td");
    cell.textContent = value ?? "";

    return cell;
}


// Update recent security events
function updateRecentEvents(events) {

    const tableBody = document.getElementById(
        "recent-events-body"
    );

    if (!tableBody) return;

    tableBody.replaceChildren();

    if (!events.length) {

        const row = document.createElement("tr");
        const cell = createCell("No security events recorded yet.");

        cell.colSpan = 6;

        row.appendChild(cell);
        tableBody.appendChild(row);

        return;
    }

    events.forEach(event => {

        const row = document.createElement("tr");

        row.appendChild(createCell(`#${event.id}`));
        row.appendChild(createCell(event.event_type));
        row.appendChild(createCell(event.file_path));

        const severityCell = document.createElement("td");
        const badge = document.createElement("span");

        badge.classList.add(
            "badge",
            String(event.severity).toLowerCase()
        );

        badge.textContent = event.severity;

        severityCell.appendChild(badge);
        row.appendChild(severityCell);

        row.appendChild(createCell(event.status));
        row.appendChild(createCell(event.timestamp));

        tableBody.appendChild(row);
    });
}


// Fetch latest dashboard information
async function refreshDashboard() {

    if (!document.getElementById("recent-events-body")) {
        return;
    }

    try {

        const response = await fetch(
            "/api/dashboard-data",
            {
                method: "GET",
                cache: "no-store"
            }
        );

        if (!response.ok) {
            throw new Error("Dashboard API request failed");
        }

        const data = await response.json();

        updateStatistics(data.stats);
        updateRecentEvents(data.events);

        console.log("SecureWatch dashboard updated.");

    } catch (error) {

        console.error("Dashboard update failed:", error);
    }
}


// Start automatic dashboard updates
document.addEventListener("DOMContentLoaded", () => {

    refreshDashboard();

    setInterval(refreshDashboard, 5000);

});

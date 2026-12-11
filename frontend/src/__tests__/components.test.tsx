import { render, screen, fireEvent } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SeverityBadge, TlpBadge } from "@/components/shared/Badges";
import { GlobalHeatmap } from "@/components/shared/GlobalHeatmap";

describe("Shared SOC UI Components", () => {
  it("renders SeverityBadge and TlpBadge with exact markings", () => {
    render(
      <div>
        <SeverityBadge score={92} label="critical" />
        <TlpBadge tlp="amber" />
      </div>
    );
    expect(screen.getByText(/critical · 92/i)).toBeInTheDocument();
    expect(screen.getByText(/TLP:amber/i)).toBeInTheDocument();
  });

  it("renders GlobalHeatmap and updates region drill-down on selection", () => {
    render(
      <GlobalHeatmap
        data={[
          { country_code: "DE", country_name: "Germany", lat: 50.1, lon: 8.7, count: 4, avg_severity: 89 },
          { country_code: "RU", country_name: "Russia", lat: 55.8, lon: 37.6, count: 7, avg_severity: 93 },
        ]}
      />
    );
    const ruButton = screen.getByRole("button", { name: /Russia \(RU\)/i });
    fireEvent.click(ruButton);
    expect(screen.getByText(/Avg Sev 93/i)).toBeInTheDocument();
    expect(screen.getByText(/7 active malicious infrastructure/i)).toBeInTheDocument();
  });
});

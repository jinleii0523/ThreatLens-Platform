import { expect, test } from "@playwright/test";

test("SOC analyst triage -> enrich -> escalate -> incident report workflow", async ({ page }) => {
  await page.goto("/login");
  await page.getByRole("button", { name: /Priya Nair/i }).click();
  await page.getByRole("button", { name: /Sign In to SOC Workspace/i }).click();

  await expect(page.getByText(/Prioritized SOC Alert Queue/i)).toBeVisible();
  const inspectBtn = page.getByRole("button", { name: /Inspect IOC:/i }).first();
  await inspectBtn.click();

  await expect(page.getByRole("dialog", { name: /Indicator detail drawer/i })).toBeVisible();
  await page.getByRole("button", { name: /One-Click Enrich/i }).click();
  await page.getByRole("button", { name: /Close drawer/i }).click();

  const escalateBtn = page.getByRole("button", { name: /^Escalate$/i }).first();
  await escalateBtn.click();
  await expect(page.getByText(/Chronological Append-Only Incident Timeline/i)).toBeVisible();
});

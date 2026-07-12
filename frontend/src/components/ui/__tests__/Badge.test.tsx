import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { Badge } from "../Badge";

describe("Badge", () => {
  it("renders text content", () => {
    render(<Badge text="Test Badge" />);
    expect(screen.getByText("Test Badge")).toBeInTheDocument();
  });

  it("renders children when text is not provided", () => {
    render(<Badge>Child Content</Badge>);
    expect(screen.getByText("Child Content")).toBeInTheDocument();
  });

  it("renders children over text when both provided", () => {
    render(<Badge text="ignored">Visible</Badge>);
    expect(screen.getByText("Visible")).toBeInTheDocument();
    expect(screen.queryByText("ignored")).not.toBeInTheDocument();
  });

  it("applies success severity styling", () => {
    render(<Badge severity="success" text="OK" />);
    const badge = screen.getByText("OK");
    expect(badge.className).toContain("text-success");
  });

  it("applies danger severity styling", () => {
    render(<Badge severity="danger" text="FAIL" />);
    const badge = screen.getByText("FAIL");
    expect(badge.className).toContain("text-danger");
  });

  it("applies warning severity styling", () => {
    render(<Badge severity="warning" text="WARN" />);
    const badge = screen.getByText("WARN");
    expect(badge.className).toContain("text-warning");
  });

  it('uses "secondary" variant for "info" severity', () => {
    render(<Badge severity="info" text="Info" />);
    const badge = screen.getByText("Info");
    expect(badge.className).toContain("text-text-muted");
  });

  it("renders empty when no text or children", () => {
    render(<Badge />);
    // renders an empty span
    const badge = document.querySelector("span");
    expect(badge).toBeInTheDocument();
    expect(badge?.textContent).toBe("");
  });
});

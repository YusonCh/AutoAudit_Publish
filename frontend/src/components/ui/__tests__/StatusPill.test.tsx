import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { StatusPill } from "../StatusPill";

describe("StatusPill", () => {
  it("renders 'Queued' for status 'queued'", () => {
    render(<StatusPill status="queued" />);
    expect(screen.getByText("Queued")).toBeInTheDocument();
  });

  it("renders 'Running' for status 'running'", () => {
    render(<StatusPill status="running" />);
    expect(screen.getByText("Running")).toBeInTheDocument();
  });

  it("renders 'Success' for status 'succeeded'", () => {
    render(<StatusPill status="succeeded" />);
    expect(screen.getByText("Success")).toBeInTheDocument();
  });

  it("renders 'Failed' for status 'failed'", () => {
    render(<StatusPill status="failed" />);
    expect(screen.getByText("Failed")).toBeInTheDocument();
  });

  it("renders 'Cancelled' for status 'cancelled'", () => {
    render(<StatusPill status="cancelled" />);
    expect(screen.getByText("Cancelled")).toBeInTheDocument();
  });

  it("renders 'Needs Review' for status 'needs_review'", () => {
    render(<StatusPill status="needs_review" />);
    expect(screen.getByText("Needs Review")).toBeInTheDocument();
  });

  it("renders 'Passed' for status 'passed'", () => {
    render(<StatusPill status="passed" />);
    expect(screen.getByText("Passed")).toBeInTheDocument();
  });

  it("renders the raw status string for unknown statuses", () => {
    render(<StatusPill status="custom_state" />);
    expect(screen.getByText("custom_state")).toBeInTheDocument();
  });

  it("uses info/secondary severity for queued", () => {
    render(<StatusPill status="queued" />);
    const badge = screen.getByText("Queued");
    // info → secondary variant
    expect(badge.className).toContain("text-text-muted");
  });

  it("uses success severity for succeeded", () => {
    render(<StatusPill status="succeeded" />);
    const badge = screen.getByText("Success");
    expect(badge.className).toContain("text-success");
  });

  it("uses danger severity for failed", () => {
    render(<StatusPill status="failed" />);
    const badge = screen.getByText("Failed");
    expect(badge.className).toContain("text-danger");
  });
});

import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Button } from "../Button";

describe("Button", () => {
  it("renders with default props", () => {
    render(<Button>Click me</Button>);
    const btn = screen.getByRole("button", { name: "Click me" });
    expect(btn).toBeInTheDocument();
  });

  it("applies primary variant styles by default", () => {
    render(<Button>Primary</Button>);
    const btn = screen.getByRole("button");
    expect(btn.className).toContain("bg-gradient-to-r");
  });

  it("applies secondary variant styles", () => {
    render(<Button variant="secondary">Secondary</Button>);
    const btn = screen.getByRole("button");
    expect(btn.className).toContain("bg-slate-200");
  });

  it("applies danger variant styles", () => {
    render(<Button variant="danger">Delete</Button>);
    const btn = screen.getByRole("button");
    expect(btn.className).toContain("bg-danger");
  });

  it("applies size classes — sm", () => {
    render(<Button size="sm">Small</Button>);
    const btn = screen.getByRole("button");
    expect(btn.className).toContain("h-8");
  });

  it("applies size classes — lg", () => {
    render(<Button size="lg">Large</Button>);
    const btn = screen.getByRole("button");
    expect(btn.className).toContain("h-12");
  });

  it("merges custom className", () => {
    render(<Button className="my-custom">Styled</Button>);
    const btn = screen.getByRole("button");
    expect(btn.className).toContain("my-custom");
  });

  it("supports disabled state", () => {
    render(<Button disabled>Disabled</Button>);
    const btn = screen.getByRole("button");
    expect(btn).toBeDisabled();
    expect(btn.className).toContain("disabled:cursor-not-allowed");
  });

  it("fires onClick handler", async () => {
    let clicked = false;
    render(<Button onClick={() => { clicked = true; }}>Fire</Button>);
    await userEvent.click(screen.getByRole("button"));
    expect(clicked).toBe(true);
  });

  it("does not fire onClick when disabled", async () => {
    let clicked = false;
    render(<Button disabled onClick={() => { clicked = true; }}>Nope</Button>);
    await userEvent.click(screen.getByRole("button"));
    expect(clicked).toBe(false);
  });

  it("supports type attribute", () => {
    render(<Button type="submit">Submit</Button>);
    expect(screen.getByRole("button")).toHaveAttribute("type", "submit");
  });

  it("forwards other HTML attributes", () => {
    render(<Button data-testid="my-btn" aria-label="custom label">Aria</Button>);
    expect(screen.getByTestId("my-btn")).toBeInTheDocument();
  });
});

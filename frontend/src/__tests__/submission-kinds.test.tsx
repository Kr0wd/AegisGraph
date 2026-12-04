import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkSubmission } from "../lib/submission";
import { Analyze } from "../pages/Analyze";

const kind = (s: string) => {
  const c = checkSubmission(s);
  return c.ok ? c.kind : c.error;
};

describe("checkSubmission", () => {
  it.each([
    ["https://example.com/x", "url"], ["example.com/login", "url"], ["example.com", "domain"], ["93.184.216.34", "ip"],
    ["a@example.com", "email"], ["a".repeat(32), "hash"], ["A".repeat(40), "hash"], ["c".repeat(64), "hash"],
    ["cve-2021-44228", "cve"], ["CVE-2024-0001", "cve"], ["actor:APT29", "actor"], ["Actor: Lazarus  Group", "actor"],
  ])("accepts %s as %s", (raw, expected) => expect(kind(raw)).toBe(expected));

  it.each([
    "", "   ", "a".repeat(31), "a".repeat(33), "CVE-1998-1234", "CVE-2021-123", "cve-oops", "actor:", "actor:a;b", "actor:x".padEnd(80, "x"),
    "actor:é", "APT29", "ftp://example.com", "not a thing",
  ])("rejects %j with a message", (raw) => {
    const c = checkSubmission(raw);
    expect(c.ok).toBe(false);
  });
});

describe("Analyze submission control", () => {
  afterEach(cleanup);
  const setup = () => {
    const onSubmit = vi.fn();
    render(<Analyze state={{ status: "idle" }} nodes={[]} onSubmit={onSubmit} onViewGraph={() => {}} />);
    return onSubmit;
  };

  it.each(["a".repeat(32), "CVE-2021-44228", "actor:APT29"])("submits %s", async (raw) => {
    const onSubmit = setup();
    await userEvent.type(screen.getByRole("textbox"), raw);
    await userEvent.click(screen.getByRole("button", { name: "Analyze" }));
    expect(onSubmit).toHaveBeenCalledWith(raw);
  });

  it("shows an error and sends nothing for a malformed value", async () => {
    const onSubmit = setup();
    await userEvent.type(screen.getByRole("textbox"), "CVE-1998-1234");
    await userEvent.click(screen.getByRole("button", { name: "Analyze" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("CVE year");
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("names every supported kind in the label", () => {
    setup();
    expect(screen.getByText(/file hash.*CVE ID.*actor:NAME/)).toBeInTheDocument();
  });
});

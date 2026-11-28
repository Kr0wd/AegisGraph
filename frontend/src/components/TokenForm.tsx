import { useState } from "react";

interface Props {
  rejected: boolean; // a token was sent and the API refused it
  onSubmit: (token: string) => void;
}

export function TokenForm({ rejected, onSubmit }: Props) {
  const [value, setValue] = useState("");
  return (
    <form
      className="card stack"
      onSubmit={(e) => {
        e.preventDefault();
        if (value.trim()) onSubmit(value.trim());
      }}
    >
      <h2>Sign in</h2>
      <p className="muted">
        Paste your personal API token. It stays in this browser tab (session storage) and is sent to the API as a
        bearer token. An administrator creates one with <code>python -m app.db.users add &lt;name&gt;</code>.
      </p>
      {rejected && <p className="banner" role="alert">That token was not accepted.</p>}
      <label>
        API token
        <input type="password" autoComplete="off" spellCheck={false} value={value} onChange={(e) => setValue(e.target.value)} />
      </label>
      <button type="submit" disabled={!value.trim()}>Sign in</button>
    </form>
  );
}

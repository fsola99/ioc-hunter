import { useState, type FormEvent } from "react";

import { NO_KEYS, type SavedKeys } from "../keys";

interface Props {
  saved: SavedKeys;
  onSave: (saved: SavedKeys) => void;
}

/** Where a visitor supplies their own provider keys, with what happens to them. */
export function KeyPanel({ saved, onSave }: Props) {
  const [virustotal, setVirustotal] = useState(saved.keys.virustotal);
  const [abuseipdb, setAbuseipdb] = useState(saved.keys.abuseipdb);
  const [remembered, setRemembered] = useState(saved.remembered);
  const hasSaved = Boolean(saved.keys.virustotal || saved.keys.abuseipdb);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    onSave({
      keys: { virustotal: virustotal.trim(), abuseipdb: abuseipdb.trim() },
      remembered,
    });
  }

  function handleForget() {
    setVirustotal("");
    setAbuseipdb("");
    setRemembered(false);
    onSave(NO_KEYS);
  }

  return (
    <section className="keys" aria-labelledby="keys-heading">
      <h2 id="keys-heading">Use your own API keys</h2>

      <form onSubmit={handleSubmit}>
        <div className="keys-fields">
          <label>
            <span>
              VirusTotal ·{" "}
              <a href="https://www.virustotal.com/gui/my-apikey" target="_blank" rel="noreferrer">
                get a free key
              </a>
            </span>
            <input
              type="password"
              autoComplete="off"
              spellCheck={false}
              required
              value={virustotal}
              onChange={(event) => setVirustotal(event.target.value)}
            />
          </label>
          <label>
            <span>
              AbuseIPDB, optional ·{" "}
              <a href="https://www.abuseipdb.com/account/api" target="_blank" rel="noreferrer">
                get a free key
              </a>
            </span>
            <input
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={abuseipdb}
              onChange={(event) => setAbuseipdb(event.target.value)}
            />
          </label>
        </div>

        <label className="keys-remember">
          <input
            type="checkbox"
            checked={remembered}
            onChange={(event) => setRemembered(event.target.checked)}
          />
          Remember on this device. Otherwise the keys are forgotten when you close the tab.
        </label>

        <div className="keys-actions">
          <button className="demand-button" type="submit" disabled={!virustotal.trim()}>
            Save keys
          </button>
          {hasSaved && (
            <button className="demand-button" type="button" onClick={handleForget}>
              Forget keys
            </button>
          )}
        </div>
      </form>

      <p className="keys-disclaimer">
        <strong>We don't use your keys for anything else.</strong> IoC Hunter is only a wrapper that
        presents VirusTotal and AbuseIPDB data more clearly. Your keys stay in your browser and pass
        through our server only to run the lookups you ask for; we don't store or log them. Lookups
        count against your own quota. The{" "}
        <a href="https://github.com/fsola99/ioc-hunter" target="_blank" rel="noreferrer">
          source code
        </a>{" "}
        is public.
      </p>
    </section>
  );
}

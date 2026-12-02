import SceneMount from "./kit/SceneMount";
import { Loader, Nav, Overlays, useSiteMotion } from "./kit/Shell";
import {
  repoUrl, profileUrl, heroStats, overviewCards, pipeline, methodCards, methodNote,
  appsTable, syntheticTable, triageTable, resultsNote, finetuneCards, stage4Improvements,
  rlBaselineTable, stage4Note, engineeringPoints, runSnippet,
} from "./data/site.js";

const loadFunnel = () => import("./three/FunnelScene");
const BASE = import.meta.env.BASE_URL;
const ext = { target: "_blank", rel: "noopener noreferrer" };
const NEW_TAB = <span className="sr-only"> (opens in a new tab)</span>;

const LINKS = [
  ["#overview", "Overview"], ["#pipeline", "Pipeline"], ["#method", "How it works"],
  ["#results", "Results"], ["#rl", "Fine-tuning"], ["#stack", "Engineering"],
];

// Stations of the sticky pipeline tour (camera stops match STATIONS in FunnelScene).
const flat = pipeline.rows.flatMap((r) => r.nodes ?? []);
const node = (t) => flat.find((n) => n.t === t);
const STAGES = [
  { k: "01", t: "Targets", s: `${node("Targets").s}, then ${node("Fetch").s}`, b: "Deliberately vulnerable apps (DVWA, DVPWA, PyGoat), a 38-case synthetic benchmark and real CVEs. Every codebase is pinned to a commit; each CVE expands into a @vuln and a @fixed variant." },
  { k: "02", t: "Three scanners", s: "Semgrep registry, Semgrep custom, Pysa", b: "Semgrep runs twice with --dataflow-traces so each finding carries its source → sink path. Pysa follows taint across functions and files for Python." },
  { k: "03", t: "Finding", s: node("Finding").s, b: "Every engine emits the same Finding with a stable sha1 id. CWEs are grouped into families (sqli, cmdi, xss…) so tools that name one bug differently still match." },
  { k: "04", t: "LLM triage", s: node("LLM triage").s, b: "Each alert goes to a local model at temperature 0 and must answer in a JSON schema. On the real apps, v3-fast keeps 72 of 79 true positives and removes 60 of 131 false alarms." },
  { k: "05", t: "Evaluate", s: node("Evaluate").s, b: "A finding hits a ground-truth entry when it lands in its location and shares its CWE family. Timeouts and bad replies are kept, never silently dropped." },
  { k: "06", t: "Report", s: node("Report").s, b: "Precision, recall per scope, false positives on known-safe code and triage accuracy, all from one command." },
];

function H2({ children }) {
  return (
    <div className="section-head">
      <h2 className="h2" data-scramble>{children}</h2>
    </div>
  );
}

function Table({ data }) {
  return (
    <div className="table-block">
      <div className="table-scroll">
        <table className="data-table">
          <caption>{data.caption}</caption>
          <thead><tr>{data.columns.map((c, j) => <th key={c} className={j > 0 ? "n" : undefined} scope="col">{c}</th>)}</tr></thead>
          <tbody>
            {data.rows.map((r, i) => (
              <tr key={i} className={r.highlight ? "hl" : undefined}>
                {r.cells.map((c, j) => <td key={j} className={[j > 0 ? "n" : "", r.up === j ? "up" : ""].join(" ").trim() || undefined}>{c}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function PrecisionBars({ data, title }) {
  const rows = data.rows.map((r) => ({ name: r.cells[0], v: parseInt(r.cells[3], 10), hl: r.highlight }));
  return (
    <figure className="bars">
      <figcaption className="label">Precision on <b>{title}</b></figcaption>
      {rows.map((r) => (
        <div key={r.name} className={`bar-row${r.hl ? " hl" : ""}`}>
          <span className="bar-name">{r.name}</span>
          <span className="bar-track" aria-hidden="true"><i style={{ width: `${r.v}%` }} /></span>
          <span className="bar-val num">{r.v}%</span>
        </div>
      ))}
    </figure>
  );
}

function Note({ n }) {
  return <p className="note"><strong>{n.title}</strong> {n.body}</p>;
}

function Col({ c, tag = true }) {
  return (
    <article className="col">
      {tag && <p className="label col-tag">{c.tag}</p>}
      <h3 className="h3">{c.title}</h3>
      <p className="card-body">{c.body}</p>
    </article>
  );
}

function Glass({ c }) {
  return (
    <article className="glass" data-tilt="">
      <span className="card-tag">{c.tag}</span>
      <h3 className="h3">{c.title}</h3>
      <p className="card-body">{c.body}</p>
    </article>
  );
}

export default function App() {
  useSiteMotion(true);
  return (
    <>
      <a className="skip-link" href="#overview">Skip to content</a>
      <Loader storageKey="vulnscan-booted" heroLabel="triage funnel rendered" />
      <Overlays />
      <Nav brand={<><span className="dot" aria-hidden="true" />vulnscan</>} links={LINKS} cta={{ href: repoUrl, label: "Source", external: true }} />

      <main>
        <header className="hero scene-section" id="top" data-section data-cursor="3d">
          <div className="scene-bg">
            <SceneMount name="hero" eager load={loadFunnel} sceneProps={{ mode: "hero" }} poster={`${BASE}posters/hero.webp`}
              alt="A 3D pipeline: alerts flow from target codebases through three scanners into an LLM triage lens; kept alerts continue to the report, rejected ones fall into a red pool. Proportions follow the measured v3-fast run." />
          </div>
          <div className="hero-copy wrap">
            <p className="label">Security research write-up</p>
            <h1 className="display hero-title">vulnscan</h1>
            <p className="hero-tag">An LLM that <span className="accent">triages</span> vulnerability scanner noise</p>
            <p className="lede">
              Semgrep and Pysa flag candidate security bugs; a local LLM reads each one in context and decides whether it is real.
              Every verdict is scored against hand-built ground truth from deliberately vulnerable apps, a synthetic benchmark, and real CVEs.
            </p>
            <div className="btn-row">
              <a className="pill pill-solid" href="#results">See the results</a>
              <a className="pill" href="#pipeline">How it works</a>
            </div>
          </div>
          <div className="hero-foot wrap">
            <dl className="stats">
              {heroStats.map((s) => (
                <div key={s.l} className="stat"><dt className="label">{s.l}</dt><dd className="num">{s.n}</dd></div>
              ))}
            </dl>
            <p className="sim-note">Each particle in the scene is one alert, simulated at the measured v3-fast rates (79 true and 131 false positives).</p>
          </div>
        </header>

        <section id="overview" className="section" data-section aria-label="Overview">
          <H2>Scanners flag it, an LLM judges it, ground truth <span className="accent">scores</span> it</H2>
          <div className="cols">{overviewCards.map((c) => <Col key={c.tag} c={c} tag={false} />)}</div>
        </section>

        <section id="pipeline" className="scene-section tour" data-section data-cursor="3d" aria-labelledby="pipeline-h">
          <div className="scene-bg">
            <SceneMount name="tour" load={loadFunnel} sceneProps={{ mode: "tour" }} poster={`${BASE}posters/tour.webp`}
              alt="The camera travels along the pipeline, stopping at each station described in the cards." />
          </div>
          <div className="scene-content">
            <div className="tour-intro wrap scrim">
              <h2 className="h2" id="pipeline-h" data-scramble>Follow one alert from scanner to <span className="accent">verdict</span></h2>
              <p className="lede">{pipeline.caption}</p>
            </div>
            <ol className="stages">
              {STAGES.map((s) => (
                <li key={s.k} className="stage wrap">
                  <div className="stage-card panel">
                    <p className="card-tag"><b>{s.k}</b> {s.s}</p>
                    <h3 className="h3">{s.t}</h3>
                    <p className="card-body">{s.b}</p>
                  </div>
                </li>
              ))}
            </ol>
          </div>
        </section>

        <section id="method" className="section" data-section aria-label="How it works">
          <H2>Six decisions that make the results <span className="accent">reproducible</span></H2>
          <div className="grid-3">{methodCards.map((c) => <Glass key={c.tag} c={c} />)}</div>
          <Note n={methodNote} />
        </section>

        <section id="results" className="section" data-section aria-label="Results">
          <H2>Precision goes up and true positives <span className="accent">stay</span></H2>
          <p className="lede section-lede">
            Triage consistently raises precision while keeping almost all true positives. Numbers are from results/report.md, model qwen3:8b (Q4_K_M), temperature 0.
          </p>
          <div className="bars-row">
            <PrecisionBars data={appsTable} title="real apps" />
            <PrecisionBars data={syntheticTable} title="the synthetic benchmark" />
          </div>
          <Table data={appsTable} />
          <Table data={syntheticTable} />
          <Table data={triageTable} />
          <Note n={resultsNote} />
        </section>

        <section id="rl" className="section" data-section aria-label="Fine-tuning">
          <H2>Training a smaller <span className="accent">judge</span></H2>
          <p className="lede section-lede">
            A research track trains a smaller, specialized triage model with reinforcement learning (GRPO), so the project doesn't depend on an 8B general model for inference.
            Round 4 implements and measures the reward and dataset improvements, and fixes the baseline the fine-tuned model must beat.
          </p>
          <div className="cols cols-2">{finetuneCards.map((c) => <Col key={c.tag} c={c} />)}</div>
          <Table data={stage4Improvements} />
          <Table data={rlBaselineTable} />
          <Note n={stage4Note} />
        </section>

        <section id="stack" className="section" data-section aria-label="Engineering">
          <H2>Every number here can be <span className="accent">rerun</span> from one command</H2>
          <div className="eng">
            <ul className="eng-list">
              {engineeringPoints.map((p) => <li key={p.strong}><strong>{p.strong}</strong>{p.rest}</li>)}
            </ul>
            <div className="terminal">
              <div className="terminal-bar"><i /><i /><i /><span>run it yourself</span></div>
              <pre><code>{runSnippet.split("\n").map((l, i) => <span key={i} className={l.startsWith("#") ? "c" : undefined}>{l}{"\n"}</span>)}</code></pre>
            </div>
          </div>
        </section>
      </main>

      <footer className="site-footer">
        <div className="footer-cta wrap">
          <h2 className="h2">Break it before they do</h2>
          <div className="btn-row" style={{ justifyContent: "center" }}>
            <a className="pill pill-solid" href={repoUrl} {...ext}>Repository <span aria-hidden="true">↗</span>{NEW_TAB}</a>
            <a className="pill" href={profileUrl} {...ext}>GitHub profile <span aria-hidden="true">↗</span>{NEW_TAB}</a>
            <a className="pill" href="#top">Back to top</a>
          </div>
        </div>
        <div className="footer-bar label"><span>vulnscan</span><span>LLM-assisted vulnerability scanning, measured and reproducible, runs locally</span><span>©2026</span></div>
      </footer>
    </>
  );
}

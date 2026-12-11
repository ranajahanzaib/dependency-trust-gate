"use client";
import {
  Activity,
  ArrowUpRight,
  Bell,
  Boxes,
  ChevronDown,
  CircleAlert,
  Clock3,
  FileText,
  GitBranch,
  Menu,
  PackageSearch,
  ScanSearch,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { useMemo, useState } from "react";
const rows = [
  {
    repo: "checkout-api",
    pkg: "fastapi",
    eco: "PyPI",
    ver: "0.115.6",
    age: "4.2 years",
    downloads: "12.4M",
    status: "Verified",
    tone: "green",
    rule: "Established package",
  },
  {
    repo: "checkout-api",
    pkg: "reqeusts",
    eco: "PyPI",
    ver: "—",
    age: "Not registered",
    downloads: "—",
    status: "Blocked",
    tone: "red",
    rule: "Similar to requests · no public package",
  },
  {
    repo: "design-system",
    pkg: "react",
    eco: "npm",
    ver: "19.1.0",
    age: "12.8 years",
    downloads: "24.8M",
    status: "Verified",
    tone: "green",
    rule: "Established package",
  },
  {
    repo: "agent-worker",
    pkg: "openai-whisperx",
    eco: "PyPI",
    ver: "—",
    age: "18 days",
    downloads: "—",
    status: "Review",
    tone: "amber",
    rule: "New package · identity needs review",
  },
  {
    repo: "data-pipeline",
    pkg: "pandas",
    eco: "PyPI",
    ver: "2.2.3",
    age: "16.4 years",
    downloads: "39.1M",
    status: "Verified",
    tone: "green",
    rule: "Established package",
  },
];
const nav = [
  [
    "Workspace",
    [
      ["Overview", Activity],
      ["Repositories", GitBranch],
      ["Scan history", Clock3],
      ["Dependency explorer", Boxes],
    ],
  ],
  [
    "Security",
    [
      ["Findings", ShieldAlert],
      ["Typosquat analysis", ScanSearch],
      ["Intelligence", PackageSearch],
      ["Policy engine", SlidersHorizontal],
    ],
  ],
  [
    "System",
    [
      ["Audit log", FileText],
      ["Registry health", Activity],
      ["Settings", Settings2],
    ],
  ],
] as const;
export default function Home() {
  const [active, setActive] = useState("Overview"),
    [query, setQuery] = useState(""),
    [menu, setMenu] = useState(false);
  const filtered = useMemo(
    () =>
      rows.filter((r) =>
        `${r.repo} ${r.pkg} ${r.status}`
          .toLowerCase()
          .includes(query.toLowerCase()),
      ),
    [query],
  );
  return (
    <main className="shell">
      <aside className={menu ? "sidebar show" : "sidebar"}>
        <div className="brand">
          <div className="brandmark">
            <ShieldCheck size={19} />
          </div>
          <span>slopguard</span>
          <button
            className="mobile-close"
            onClick={() => setMenu(false)}
            aria-label="Close navigation"
          >
            ×
          </button>
        </div>
        <button className="workspace">
          <span className="workspace-icon">E</span>
          <span className="workspace-copy">
            <b>Example workspace</b>
            <small>Workspace</small>
          </span>
          <ChevronDown size={15} />
        </button>
        {nav.map(([group, links]) => (
          <section className="nav-group" key={group}>
            <h3>{group}</h3>
            {links.map(([label, Icon]) => (
              <button
                key={label}
                className={"nav-link " + (active === label ? "selected" : "")}
                onClick={() => setActive(label)}
              >
                <Icon size={16} />
                <span>{label}</span>
                {label === "Findings" && <em>3</em>}
              </button>
            ))}
          </section>
        ))}
        <div className="sidebar-bottom">
          <div className="plan">
            <span className="sample-dot" />
            Example registry status<small>Static sample status</small>
          </div>
          <div className="user">
            <div className="avatar">D</div>
            <span>
              <b>Demo account</b>
              <small>Sample profile</small>
            </span>
            <ChevronDown size={15} />
          </div>
        </div>
      </aside>
      <section className="content">
        <header className="topbar">
          <button
            className="menu-button"
            onClick={() => setMenu(true)}
            aria-label="Open navigation"
          >
            <Menu />
          </button>
          <div className="crumb">
            Workspace <span>/</span> <b>{active}</b>
          </div>
          <div className="top-actions">
            <div className="mode">
              <span />
              Demo data
            </div>
            <button className="icon-button" aria-label="Notifications">
              <Bell size={17} />
              <i />
            </button>
            <button className="avatar small" aria-label="Account menu">
              D
            </button>
          </div>
        </header>
        <div className="page">
          <div className="heading-row">
            <div>
              <div className="eyebrow">
                <span className="pulse" />
                SAMPLE SECURITY OVERVIEW <span className="muted">·</span> SAMPLE
                DATA
              </div>
              <h1>Dependency security overview</h1>
              <p>
                Illustrative dashboard content. These records are not live scan
                results.
              </p>
            </div>
            <button className="primary" onClick={() => setActive("New scan")}>
              <span>＋</span> New scan <kbd>⌘ K</kbd>
            </button>
          </div>
          <div className="banner">
            <div className="banner-icon">
              <ShieldCheck size={20} />
            </div>
            <div className="banner-copy">
              <b>Dashboard preview</b>
              <span>
                Synthetic sample data · no scans or registry requests are
                running.
              </span>
            </div>
            <button onClick={() => setActive("Policy engine")}>
              View policy <ArrowUpRight size={15} />
            </button>
          </div>
          <div className="stats">
            <Stat
              icon={<ShieldAlert />}
              label="Blocked"
              value="1"
              delta="↑ 1 this week"
              color="red"
            />
            <Stat
              icon={<CircleAlert />}
              label="Needs review"
              value="1"
              delta="Requires attention"
              color="amber"
            />
            <Stat
              icon={<ShieldCheck />}
              label="Verified"
              value="284"
              delta="Across sample repositories"
              color="green"
            />
            <Stat
              icon={<GitBranch />}
              label="Repositories"
              value="5"
              delta="Example status only"
              color="blue"
            />
          </div>
          <div className="section-title">
            <div>
              <h2>Dependency activity</h2>
              <span>Example decisions shown for the dashboard preview</span>
            </div>
            <button className="select-button">
              Last 7 days <ChevronDown size={14} />
            </button>
          </div>
          <div className="chart-card">
            <div className="chart-head">
              <div>
                <b>Admission decisions</b>
                <small>Dependency references checked over time</small>
              </div>
              <div className="legend">
                <span>
                  <i className="l-green" />
                  Allowed
                </span>
                <span>
                  <i className="l-amber" />
                  Review
                </span>
                <span>
                  <i className="l-red" />
                  Blocked
                </span>
              </div>
            </div>
            <div className="chart">
              <div className="ylabels">
                <span>80</span>
                <span>60</span>
                <span>40</span>
                <span>20</span>
                <span>0</span>
              </div>
              <div className="plot">
                <div className="gridlines">
                  <i />
                  <i />
                  <i />
                  <i />
                  <i />
                </div>
                <svg
                  viewBox="0 0 840 160"
                  preserveAspectRatio="none"
                  role="img"
                  aria-label="Seven day trend: allowed dependencies rise steadily, one review and one blocked"
                >
                  <defs>
                    <linearGradient id="fill" x1="0" x2="0" y1="0" y2="1">
                      <stop offset="0" stopColor="#4f8cff" stopOpacity=".18" />
                      <stop offset="1" stopColor="#4f8cff" stopOpacity="0" />
                    </linearGradient>
                  </defs>
                  <path
                    d="M0 118 C50 113 65 101 120 106 S195 95 240 97 S315 81 360 88 S430 69 480 78 S550 55 600 64 S680 42 720 48 S795 24 840 30 L840 160 L0 160Z"
                    fill="url(#fill)"
                  />
                  <path
                    d="M0 118 C50 113 65 101 120 106 S195 95 240 97 S315 81 360 88 S430 69 480 78 S550 55 600 64 S680 42 720 48 S795 24 840 30"
                    fill="none"
                    stroke="#6c9eff"
                    strokeWidth="2.5"
                  />
                  <path
                    d="M0 149 C130 149 180 142 240 146 S390 138 480 143 S620 136 720 138 S790 128 840 132"
                    fill="none"
                    stroke="#fbbf24"
                    strokeWidth="2"
                  />
                  <path
                    d="M0 157 L240 157 L360 151 L480 157 L610 155 L720 157 L840 150"
                    fill="none"
                    stroke="#f87171"
                    strokeWidth="2"
                  />
                </svg>
                <div className="xlabels">
                  <span>Dec 3</span>
                  <span>Dec 4</span>
                  <span>Dec 5</span>
                  <span>Dec 6</span>
                  <span>Dec 7</span>
                  <span>Dec 8</span>
                  <span>Dec 9</span>
                </div>
              </div>
            </div>
          </div>
          <div className="section-title table-title">
            <div>
              <h2>Recent findings</h2>
              <span>Sample records with illustrative evidence</span>
            </div>
            <button
              className="text-button"
              onClick={() => setActive("Findings")}
            >
              View all findings <ArrowUpRight size={14} />
            </button>
          </div>
          <div className="table-card">
            <div className="table-toolbar">
              <label className="search">
                <Search size={15} />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter packages or repositories…"
                />
                <kbd>⌘ F</kbd>
              </label>
              <button className="filter-button">
                <SlidersHorizontal size={15} /> Filters <span>2</span>
              </button>
              <button className="select-button">
                All repositories <ChevronDown size={14} />
              </button>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>PACKAGE</th>
                    <th>REPOSITORY</th>
                    <th>REGISTRY</th>
                    <th>AGE</th>
                    <th>VERDICT</th>
                    <th>POLICY EVIDENCE</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((r, i) => (
                    <tr key={i}>
                      <td>
                        <span className="package">
                          <span className="package-icon">
                            {r.eco === "npm" ? "⬡" : "Py"}
                          </span>
                          <b>{r.pkg}</b>
                        </span>
                      </td>
                      <td className="repo">{r.repo}</td>
                      <td>
                        <span className="ecosystem">{r.eco}</span>
                      </td>
                      <td
                        className={
                          r.age === "Not registered" ? "bad-age" : "age"
                        }
                      >
                        {r.age}
                      </td>
                      <td>
                        <span className={"badge " + r.tone}>
                          <i />
                          {r.status}
                        </span>
                      </td>
                      <td className="rule">{r.rule}</td>
                      <td>
                        <button
                          className="row-more"
                          aria-label={`Inspect ${r.pkg}`}
                          onClick={() => setActive("Findings")}
                        >
                          ↗
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <footer className="table-footer">
              <span>
                Showing <b>{filtered.length}</b> of 5 sample dependency
                references
              </span>
              <button onClick={() => setActive("Dependency explorer")}>
                Open dependency explorer <ArrowUpRight size={14} />
              </button>
            </footer>
          </div>
          <footer className="foot">
            <span>
              <span className="sample-dot" /> Illustrative records · not
              registry-verified
            </span>
            <span>
              SlopGuard v0.1.0 <span>·</span> Static demonstration
            </span>
          </footer>
        </div>
      </section>
    </main>
  );
}
function Stat({
  icon,
  label,
  value,
  delta,
  color,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  delta: string;
  color: string;
}) {
  return (
    <article className="stat">
      <div className="stat-top">
        <span>{label}</span>
        <i className={color}>{icon}</i>
      </div>
      <div className="stat-number">{value}</div>
      <div className="stat-delta">
        <span className={color === "red" ? "trend-red" : ""}>
          {color === "red" ? "↗" : color === "green" ? "✓" : "•"}
        </span>
        {delta}
      </div>
    </article>
  );
}

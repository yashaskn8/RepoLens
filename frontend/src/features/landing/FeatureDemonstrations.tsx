import { ArrowRight, Box, Braces, ChevronRight, CircleHelp, ClipboardList, Code2, FileCode, FileDiff, GitCommitHorizontal, GitPullRequest, Layers, Link2, LockKeyhole, PackageSearch, PanelsTopLeft, ScanSearch, UserCheck } from 'lucide-react';
import { useId, useState } from 'react';
import styles from './LandingFeatures.module.css';

function PrismDrawing() {
  const gradient = useId();
  return (
    <svg className={styles.prism} viewBox="0 0 320 230" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id={gradient} x1="50" y1="15" x2="204" y2="216" gradientUnits="userSpaceOnUse">
          <stop stopColor="#b9dcff" stopOpacity=".26" />
          <stop offset=".55" stopColor="#5486ad" stopOpacity=".37" />
          <stop offset="1" stopColor="#16263a" stopOpacity=".85" />
        </linearGradient>
      </defs>
      <path className={styles.prismGuides} d="M10 61h53l19 18m204-21h-35l-18 21M10 165h46l25-22m229 26h-41l-22-19M160 8v28m0 166v20" />
      <ellipse className={styles.prismOrbit} cx="160" cy="120" rx="141" ry="76" transform="rotate(-19 160 120)" />
      <ellipse className={styles.prismOrbit} cx="160" cy="120" rx="130" ry="64" transform="rotate(-19 160 120)" />
      <path d="m36 141 124-64 124 57-124 64z" fill={'url(#' + gradient + ')'} stroke="currentColor" strokeOpacity=".45" />
      <path d="m36 116 124-64 124 57-124 64z" fill={'url(#' + gradient + ')'} stroke="currentColor" strokeOpacity=".65" />
      <path d="m36 91 124-64 124 57-124 64z" fill={'url(#' + gradient + ')'} stroke="currentColor" />
      <path d="M36 91v10l124 57 124-64V84M160 148v10M36 116v10l124 57 124-64v-10M160 173v10M36 141v10l124 57 124-64v-10" stroke="currentColor" strokeOpacity=".55" />
      <path d="m78 91 82-42 83 38-83 43z" stroke="currentColor" strokeOpacity=".32" />
      <path d="m94 84 23 11 43-22 37 17m-80 5 44 20 55-29" stroke="currentColor" strokeWidth="1.4" />
      <path className={styles.prismGuides} d="M117 95v48m44-28v50m36-75v50" />
      <circle cx="117" cy="95" r="3" fill="currentColor" />
      <circle cx="160" cy="73" r="3" fill="currentColor" />
      <circle cx="161" cy="115" r="3" fill="currentColor" />
      <circle cx="197" cy="90" r="3" fill="currentColor" />
    </svg>
  );
}

export function SyntaxDemo() {
  return (
    <div className={styles.syntax}>
      <div className={styles.specimen}>
        <div className={styles.specimenHeader}><FileCode size={16} aria-hidden="true" /><code>projects.ts</code></div>
        <div className={styles.sourceLines}>
          <code><span aria-hidden="true">1</span><span>function list(id) {'{'}</span></code>
          <code className={styles.citedLine}><span aria-hidden="true">2</span><span>return db.get(id)</span></code>
          <code><span aria-hidden="true">3</span><span>{'}'}</span></code>
        </div>
      </div>
      <PrismDrawing />
      <div className={styles.projection}>
        <div className={styles.specimenHeader}><Braces size={16} aria-hidden="true" /><strong>Parsed structure</strong></div>
        <ul className={styles.tree}>
          <li><span>Function <code>list</code></span>
            <ul>
              <li><span>Parameter <code>id</code></span></li>
              <li><span className={styles.citedLine}>Call <code>db.get</code><small>Line 2</small></span></li>
            </ul>
          </li>
        </ul>
      </div>
    </div>
  );
}

export function EvidenceDemo() {
  return (
    <div className={styles.evidence}>
      <div className={styles.citation}>
        <div className={styles.specimenHeader}><FileCode size={16} aria-hidden="true" /><code>cache.ts</code><span className={styles.context}>Lines 24–26</span></div>
        <div className={styles.sourceLines}>
          <code className={styles.citedLine}><span aria-hidden="true">24</span><span>const key = request.id</span></code>
          <code><span aria-hidden="true">25</span><span>const value = load(key)</span></code>
          <code><span aria-hidden="true">26</span><span>return value</span></code>
        </div>
        <p className={styles.evidenceReference}><Link2 size={15} aria-hidden="true" /><span>Line 24 shows how the key is built.</span></p>
      </div>
      <div className={styles.evidenceLens}>
        <div className={styles.specimenHeader}><ScanSearch size={16} aria-hidden="true" /><strong>Evidence review</strong></div>
        <dl className={styles.evidenceNotes}>
          <div><dt>Candidate claim</dt><dd>The cache key may be missing project scope.</dd></div>
          <div><dt>Independent check</dt><dd>Is <code>request.id</code> unique across projects?</dd></div>
        </dl>
        <p className={styles.reviewNote}><CircleHelp size={16} aria-hidden="true" />This excerpt needs more context.</p>
      </div>
    </div>
  );
}

const impactTargets = [
  { label: 'API client', relation: 'Direct caller', icon: Code2, detail: 'Check whether the client still requests the old path.' },
  { label: 'Projects workspace', relation: 'Downstream view', icon: PanelsTopLeft, detail: 'Check how the view handles the client’s response.' },
  { label: 'Route signature', relation: 'Contract check', icon: Braces, detail: 'Compare the method and path in both revisions.' },
];

export function ImpactDemo() {
  const [selected, setSelected] = useState(0);

  return (
    <div className={styles.impact}>
      <div className={styles.impactMap}>
        <svg className={styles.connections} viewBox="0 0 100 3" preserveAspectRatio="none" fill="none" aria-hidden="true">
          <path className={styles.connectorTrack} vectorEffect="non-scaling-stroke" d="M0 1.5H44M44 .5v2M44 .5H100M44 1.5H100M44 2.5H100" />
          {impactTargets.map(({ label }, index) => (
            <path key={label} className={styles.trace} data-current={index === selected} pathLength="1" vectorEffect="non-scaling-stroke" d={`M0 1.5H44V${index + .5}H100`} />
          ))}
        </svg>
        <div className={styles.changedContract}>
          <div className={styles.specimenHeader}><GitPullRequest size={16} aria-hidden="true" /><strong>Changed route</strong></div>
          <div className={styles.contractDiff}>
            <code><del>− GET /projects</del></code>
            <code><ins>+ GET /v2/projects</ins></code>
          </div>
        </div>
        <div className={styles.callers} role="group" aria-label="Example impact paths">
          {impactTargets.map(({ label, relation, icon: Icon }, index) => (
            <button key={label} type="button" aria-pressed={index === selected} onClick={() => setSelected(index)}>
              <Icon size={18} aria-hidden="true" />
              <span><strong>{label}</strong><small>{relation}</small></span>
              <ChevronRight className={styles.callerArrow} size={15} aria-hidden="true" />
            </button>
          ))}
        </div>
      </div>
      <p className={styles.impactDetail} aria-live="polite"><strong>{impactTargets[selected].label}</strong><span>{impactTargets[selected].detail}</span></p>
    </div>
  );
}

export function PatchDemo() {
  return (
    <div className={styles.patch}>
      <div className={styles.specimen}>
        <div className={styles.specimenHeader}><FileCode size={16} aria-hidden="true" /><code>settings.ts</code><span className={styles.context}>Candidate diff</span></div>
        <div className={styles.diff}>
          <div className={styles.diffHunk}><span>Old</span><span>New</span><code>formatDate</code></div>
          <div><span>18</span><span aria-hidden="true">·</span><code><del>− const result = format(date)</del></code></div>
          <div><span aria-hidden="true">·</span><span>18</span><code><ins>+ const result = format(date, <mark>locale</mark>)</ins></code></div>
          <div><span>19</span><span>19</span><code>return result</code></div>
        </div>
      </div>
      <ol className={styles.steps} aria-label="Remediation steps">
        <li><ClipboardList size={17} aria-hidden="true" /><div><strong>Investigate</strong><p>Gather context and state a hypothesis.</p></div></li>
        <li><FileDiff size={17} aria-hidden="true" /><div><strong>Validate candidate</strong><p>Propose the diff, run checks, and parse the source.</p></div></li>
        <li><UserCheck size={17} aria-hidden="true" /><div><strong>Operator sign-off</strong><p>Review the patch and its checks.</p></div></li>
      </ol>
    </div>
  );
}

const scannerInputs = [
  { name: 'Semgrep', output: 'Source rule matches', icon: Code2 },
  { name: 'Trivy', output: 'Image package findings', icon: Box },
  { name: 'OSV', output: 'Dependency advisories', icon: PackageSearch },
];

export function ScannersDemo() {
  return (
    <div className={styles.scanners}>
      <dl className={styles.sources}>
        {scannerInputs.map(({ name, output, icon: Icon }) => (
          <div key={name}><Icon size={17} aria-hidden="true" /><dt>{name}</dt><dd>{output}</dd></div>
        ))}
      </dl>
      <svg className={styles.mergeDiagram} viewBox="0 0 160 128" preserveAspectRatio="none" fill="none" aria-hidden="true">
        <path vectorEffect="non-scaling-stroke" d="M0 20h28c31 0 23 44 52 44h80M0 64h160M0 108h28c31 0 23-44 52-44h80" stroke="currentColor" strokeOpacity=".6" />
        <path className={styles.mergeCore} vectorEffect="non-scaling-stroke" d="m77 64 13-14 13 14-13 14-13-14Z" stroke="currentColor" />
        <circle cx="90" cy="64" r="3.5" fill="currentColor" /><path d="m146 60 5 4-5 4" stroke="currentColor" vectorEffect="non-scaling-stroke" />
      </svg>
      <div className={styles.scanResult}>
        <div className={styles.specimenHeader}><Layers size={16} aria-hidden="true" /><strong>Unified findings</strong></div>
        <ul>
          <li>Shared finding format</li>
          <li>Duplicate results merged</li>
          <li>Coverage recorded</li>
        </ul>
      </div>
    </div>
  );
}

export function DeliveryDemo() {
  return (
    <div className={styles.delivery}>
      <div className={styles.deliveryRecord}>
        <div className={styles.specimenHeader}><GitCommitHorizontal size={17} aria-hidden="true" /><strong>Delivery preview</strong></div>
        <dl>
          <div><dt>Revision</dt><dd>Exact revision under review</dd></div>
          <div><dt>Payload</dt><dd>Digest recorded for this preview</dd></div>
        </dl>
      </div>
      <ol className={styles.deliveryFlow} aria-label="Delivery sequence">
        <li><FileCode size={17} aria-hidden="true" /><div><strong>Preview</strong><p>Inspect the recorded changes.</p></div></li>
        <li className={styles.approval}><LockKeyhole size={17} aria-hidden="true" /><div><strong>Operator approval required</strong><p>Authorize the recorded preview.</p></div></li>
        <li><ArrowRight size={17} aria-hidden="true" /><div><strong>Authorized delivery</strong><p>Review comment or remediation branch.</p></div></li>
      </ol>
    </div>
  );
}

/**
 * AI Threat Intelligence: the active model's real results (GET /api/ml/model) and the
 * Analyze box (POST /api/ml/analyze). Every number on this page comes from the training run
 * that produced the model; nothing is typed in by hand.
 */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { applyProgressBars, refreshIcons, setBusy, toast } from "../core/ui.js";

const root = document.getElementById("intel-root");
const pct = (x, digits = 1) => `${(x * 100).toFixed(digits)}%`;
const FAMILY_NAME = { payload: "Payload", source: "This IP", target: "Whole site" };

function card(title, iconName, children, extra = {}) {
  return el("section", { class: `card intel-card ${extra.class || ""}`, "aria-label": title }, [
    el("div", { class: "card-header" }, [el("h2", { class: "card-title" }, [icon(iconName), title]), extra.tag || null]),
    ...children,
  ]);
}

function table(headings, rows, caption) {
  return el("div", { class: "intel-table" }, el("table", {}, [
    caption ? el("caption", {}, caption) : null,
    el("thead", {}, el("tr", {}, headings.map((h) => el("th", { scope: "col" }, h)))),
    el("tbody", {}, rows),
  ]));
}

function bar(value, max, label) {
  const share = max > 0 ? Math.max(0, Math.min(1, value / max)) : 0;
  return el("div", { class: "intel-bar", title: label },
    el("div", { class: "intel-bar-fill", "data-progress": String(Math.round(share * 100)) }));
}

// ----------------------------------------------------------------------------- sections

const isEnsemble = (m) => m.kind === "ensemble";
const MODEL_NAMES = { rf: "Random Forest", gb: "Gradient Boosting", lstm: "LSTM", transformer: "Transformer",
  ensemble: "Ensemble (all four)", autoencoder: "Autoencoder" };

function header(m) {
  const intro = isEnsemble(m)
    ? "Four models (Random Forest, Gradient Boosting, LSTM and Transformer) vote on each web request: Normal, SQL Injection, XSS, Brute Force or DDoS. An Autoencoder trained on normal traffic flags anything unlike normal as Other / Unknown. These are their real results on data they never saw during training."
    : "A Random Forest classifies each web request as Normal, SQL Injection, XSS, Brute Force or DDoS. These are its real results on data it never saw during training.";
  return el("div", { class: "missions-hero intel-hero" }, [
    el("div", {}, [el("span", { class: "eyebrow" }, "Operate"), el("h1", {}, "AI Threat Intelligence"),
      el("p", { class: "muted" }, intro)]),
    el("div", { class: "intel-model-tags" }, [
      el("span", { class: "tag tag--lime" }, `Model v${m.version}`),
      el("span", { class: "tag tag--cyan" }, isEnsemble(m) ? "Ensemble · 4 models + autoencoder" : `Random Forest · ${m.trees} trees`),
      isEnsemble(m) ? el("span", { class: "tag tag--muted" }, `TensorFlow ${m.environment.tensorflow}`)
        : el("span", { class: "tag tag--muted" }, m.calibration.used ? "Calibrated confidence" : "Tree vote share"),
      el("span", { class: "tag tag--muted" }, `Trained ${new Date(m.trained_at).toLocaleDateString()}`),
    ]),
  ]);
}

function kpis(m) {
  const items = [
    ["Test accuracy", pct(m.metrics.accuracy), `${m.dataset.files.test.rows} requests it never saw`],
    ["Macro F1", m.metrics.macro_f1.toFixed(3), isEnsemble(m) ? "ensemble, average over the 5 classes" : "average over the 5 classes"],
    ["Hard-set detection", pct(m.hard.attack_detection_rate), "attacks from a different source"],
    ["Text-only detection", pct(m.hard.text_only.attack_detection_rate), "same attacks, sent by a quiet visitor"],
    ["False alarms", pct(m.hard.false_alarm_rate), "tricky but harmless inputs flagged"],
  ];
  return el("div", { class: "intel-kpis" }, items.map(([label, value, hint]) =>
    el("div", { class: "stat" }, [el("span", { class: "stat-label" }, label), el("span", { class: "stat-value" }, value),
      el("span", { class: "stat-hint" }, hint)])));
}

function baselines(m) {
  const rows = [
    ["Random Forest (this model)", m.metrics, m.hard.attack_detection_rate, true],
    ["Hand-written rules (regex + thresholds)", m.baselines.rules, m.baselines.rules.hard.attack_detection_rate],
    ["Always guess \"Normal\"", m.baselines.dummy, null],
  ];
  return card("Model vs baselines", "scale", [
    table(["Detector", "Accuracy", "Macro F1", "Hard-set detection"], rows.map(([name, s, hard, ours]) =>
      el("tr", { class: ours ? "is-ours" : "" }, [el("th", { scope: "row" }, name), el("td", {}, pct(s.accuracy)),
        el("td", {}, s.macro_f1.toFixed(3)), el("td", {}, hard === null ? "n/a" : pct(hard))])),
    "Same test set for all three. A model is only worth having if it beats simple rules."),
  ]);
}

function perClass(m) {
  return card("Per class (test set)", "list", [
    table(["Class", "Precision", "Recall", "F1", "Requests"], m.classes.map((c) => {
      const s = m.metrics.per_class[c];
      return el("tr", {}, [el("th", { scope: "row" }, m.class_names[c]), el("td", {}, pct(s.precision)),
        el("td", {}, pct(s.recall)), el("td", {}, s.f1.toFixed(3)), el("td", {}, String(s.support))]);
    }), "Precision: of the requests flagged as this class, how many really were. Recall: of the real ones, how many were caught."),
  ]);
}

function confusion(m) {
  const cm = m.metrics.confusion_matrix;
  const cells = [el("div", { class: "cm-corner" }, ["Actual ", icon("arrow-down"), " / Predicted ", icon("arrow-right")])];
  m.classes.forEach((c) => cells.push(el("div", { class: "cm-head" }, m.class_names[c])));
  cm.forEach((row, i) => {
    const total = row.reduce((a, b) => a + b, 0) || 1;
    cells.push(el("div", { class: "cm-head cm-row" }, m.class_names[m.classes[i]]));
    row.forEach((count, j) => {
      const share = count / total;
      const cell = el("div", { class: `cm-cell${i === j ? " is-diagonal" : count ? " is-error" : ""}`,
        title: `${count} ${m.class_names[m.classes[i]]} requests predicted as ${m.class_names[m.classes[j]]} (${pct(share)} of that row)` },
      [el("strong", {}, String(count)), el("span", {}, pct(share, 0))]);
      cell.dataset.share = String(share);
      cells.push(cell);
    });
  });
  const grid = el("div", { class: "cm-grid", role: "table", "aria-label": "Confusion matrix" }, cells);
  return card("Confusion matrix (test set)", "grid-3x3", [grid,
    el("p", { class: "muted intel-note" }, "Each row is what the request really was; each column is what the model said. The diagonal is correct; everything else is a mistake.")]);
}

function hardSet(m) {
  const subsets = [["unseen source", "Attacks from a different project (PayloadsAllTheThings)"],
    ["disguised", "The same attacks written to dodge filters (mixed case, /**/, URL-encoding)"],
    ["tricky benign", "Harmless inputs that look suspicious (O'Brien, \"select a size\")"]];
  const rows = subsets.map(([key, text]) => {
    const s = m.hard[key];
    const t = m.hard.text_only[key];
    return el("tr", {}, [el("th", { scope: "row" }, key), el("td", {}, text), el("td", {}, `${pct(s.rate)} (${s.correct}/${s.rows})`),
      el("td", {}, `${pct(t.rate)}`)]);
  });
  return card("Hard set: never used for training", "flask-conical", [
    table(["Subset", "What it is", "Correct", "Text only"], rows,
      "\"Text only\" sends the same inputs from a quiet, ordinary visitor, so the model cannot lean on suspicious behaviour."),
    el("p", { class: "muted intel-note" }, `Hand-written rules caught ${pct(m.baselines.rules.hard.attack_detection_rate)} of these attacks.`),
  ]);
}

function importance(m) {
  const items = m.importance.slice(0, 12);
  const max = Math.max(...items.map((i) => i.importance), 0.0001);
  return card("What the model relies on", "bar-chart-3", [
    el("ul", { class: "importance-list" }, items.map((item) => el("li", {}, [
      el("span", { class: "importance-name" }, [el("span", { class: `family-dot is-${item.family}` }), item.label]),
      bar(item.importance, max, `${item.label}: macro F1 drops by ${item.importance.toFixed(4)} when shuffled`),
      el("span", { class: "mono importance-value" }, item.importance.toFixed(3)),
    ]))),
    el("ul", { class: "family-legend" }, Object.entries(FAMILY_NAME).map(([k, v]) => el("li", {}, [el("span", { class: `family-dot is-${k}` }), v]))),
    el("p", { class: "muted intel-note" }, "Permutation importance on the test set: how much macro F1 drops when one feature is shuffled. It is not the forest's built-in importance, which favours features with many different values."),
  ]);
}

function comparison(m) {
  const rows = Object.entries(m.models).map(([key, s]) => [MODEL_NAMES[key], s, key === "ensemble",
    key === "ensemble" ? "-" : (m.ensemble.weights[key] ?? 0).toFixed(1)]);
  rows.push(["Hand-written rules", { ...m.baselines.rules, hard: m.baselines.rules.hard }, false, "-"]);
  return card("Every model, same test", "scale", [
    table(["Model", "Weight", "Accuracy", "Macro F1", "Hard-set detection", "Text only", "False alarms"],
      rows.map(([name, s, ours, weight]) => el("tr", { class: ours ? "is-ours" : "" }, [
        el("th", { scope: "row" }, name), el("td", { class: "mono" }, weight), el("td", {}, pct(s.accuracy)),
        el("td", {}, s.macro_f1.toFixed(3)), el("td", {}, pct(s.hard.attack_detection_rate)),
        el("td", {}, s.hard.text_only ? pct(s.hard.text_only.attack_detection_rate) : "-"),
        el("td", {}, pct(s.hard.false_alarm_rate))])),
      "Weight: each model's share of the ensemble vote, chosen on a validation set the models did not train on (lowest log loss)."),
    el("p", { class: "muted intel-note" }, `Always guessing "Normal" scores ${pct(m.baselines.dummy.accuracy)} accuracy. ${m.models.ensemble.unknown_flags} of ${m.dataset.files.test.rows} test requests were flagged Other / Unknown by the autoencoder.`),
  ], { class: "intel-wide" });
}

function autoencoderCard(m) {
  const a = m.autoencoder;
  return card("Autoencoder: anomaly detection", "radar", [
    el("ul", { class: "intel-facts" }, [
      el("li", {}, "Trained only on normal requests: it learns to rebuild them through a 6-number bottleneck. A request it rebuilds badly is unlike normal traffic."),
      el("li", {}, [`Threshold τ = ${a.tau.toFixed(4)}: the ${a.tau_percentile}th percentile of the error on held-out normal requests. Error above τ = anomaly (report: A(X) > τ).`]),
      el("li", {}, `On the test set, telling attacks from normal without any attack labels: ROC-AUC ${a.evaluation.roc_auc.toFixed(3)}, ${pct(a.evaluation.detection_rate)} of attacks above τ, ${pct(a.evaluation.false_alarm_rate)} of normal requests above τ.`),
      el("li", {}, "In the ensemble it only speaks when the four classifiers say Normal: then a high error turns the answer into Other / Unknown, so unfamiliar traffic is not waved through."),
    ]),
  ]);
}

function shapCard(m) {
  const items = m.shap.ranking.slice(0, 10);
  const max = Math.max(...items.map((i) => i.mean_abs_shap), 0.0001);
  return card("SHAP: which features move predictions", "sigma", [
    el("ul", { class: "importance-list" }, items.map((item) => el("li", {}, [
      el("span", { class: "importance-name" }, item.label),
      bar(item.mean_abs_shap, max, `${item.label}: mean |SHAP| ${item.mean_abs_shap}`),
      el("span", { class: "mono importance-value" }, item.mean_abs_shap.toFixed(3)),
    ]))),
    el("p", { class: "muted intel-note" }, `Mean absolute SHAP value over ${m.shap.rows} test requests (${m.shap.method}). SHAP splits each prediction into a share per feature; a bigger average share means the feature changes decisions more often.`),
  ]);
}

function benchmarkCard(m) {
  const b = m.benchmark;
  if (!b || !b.available) return null;
  const names = { rf: "Random Forest", gb: "Gradient Boosting", ensemble: "RF + GB average" };
  const rows = Object.entries(names).map(([key, name]) => {
    const s = b.models[key];
    return el("tr", { class: key === "ensemble" ? "is-ours" : "" }, [el("th", { scope: "row" }, name), el("td", {}, pct(s.accuracy)),
      el("td", {}, s.macro_f1.toFixed(3)), el("td", {}, pct(s.detection_rate)), el("td", {}, pct(s.false_alarm_rate)),
      el("td", {}, pct(s.new_attack_detection))]);
  });
  const ae = b.models.autoencoder;
  rows.push(el("tr", {}, [el("th", { scope: "row" }, "Autoencoder (no attack labels)"), el("td", {}, "-"), el("td", {}, "-"),
    el("td", {}, pct(ae.detection_rate)), el("td", {}, pct(ae.false_alarm_rate)), el("td", {}, pct(ae.new_attack_detection))]));
  const ens = b.models.ensemble.per_class;
  return card("Benchmark: NSL-KDD", "library", [
    el("p", { class: "muted intel-note" }, `The public intrusion-detection dataset from the report: ${b.train_rows.toLocaleString()} network connections to train (KDDTrain+), ${b.test_rows.toLocaleString()} to test (KDDTest+), 41 features, 5 classes. ${b.new_attack_rows.toLocaleString()} test attacks are of types never seen in training.`),
    table(["Model", "Accuracy", "Macro F1", "Attacks detected", "False alarms", "New attack types caught"], rows,
      `Autoencoder ROC-AUC ${ae.roc_auc.toFixed(3)}. Published results on KDDTest+ are usually 75-85% accuracy: this test is hard on purpose.`),
    table(["Class", "Precision", "Recall", "Connections"], b.classes.map((c) => el("tr", {}, [el("th", { scope: "row" }, c),
      el("td", {}, pct(ens[c].precision)), el("td", {}, pct(ens[c].recall)), el("td", {}, ens[c].support.toLocaleString())])),
      "RF + GB average, per class. U2R and R2L are rare in training, so they are caught least."),
    el("p", { class: "muted intel-note" }, b.note),
  ], { class: "intel-wide" });
}

function datasetCard(m) {
  const projects = {};
  m.dataset.sources.forEach((s) => {
    const key = `${s.project}|${s.role}`;
    projects[key] ||= { project: s.project, licence: s.licence, role: s.role, files: 0, labels: new Set() };
    projects[key].files += 1;
    projects[key].labels.add(s.label);
  });
  const role = { train: "Training + test pool", hard: "Hard set only", vocabulary: "Words for benign inputs",
    benchmark: "NSL-KDD benchmark" };
  const files = m.dataset.files;
  return card("Data and training", "database", [
    table(["Source", "Licence", "Used for", "Files"], Object.values(projects).map((p) =>
      el("tr", {}, [el("th", { scope: "row" }, p.project), el("td", {}, p.licence), el("td", {}, `${role[p.role]} (${[...p.labels].join(", ")})`),
        el("td", {}, String(p.files))]))),
    el("ul", { class: "intel-facts" }, [
      el("li", {}, `Rows: ${files.train.rows} training, ${files.test.rows} test, ${files.hard.rows} hard set.`),
      el("li", {}, `Attack payloads: ${m.dataset.attack_payloads.sqli.train_pool + m.dataset.attack_payloads.sqli.test_pool} SQL injection and ${m.dataset.attack_payloads.xss.train_pool + m.dataset.attack_payloads.xss.test_pool} XSS strings, split 80/20 by group so near-copies never cross between training and test.`),
      ...m.dataset.notes.map((n) => el("li", {}, n)),
      el("li", {}, `Tuned with 5-fold grouped cross-validation (macro F1 ${m.cv_macro_f1.toFixed(3)}): max_depth ${m.params.max_depth ?? "none"}, min_samples_leaf ${m.params.min_samples_leaf}, class_weight balanced.`),
      el("li", {}, `Calibration: Brier score ${m.calibration.brier_vote_share} (vote share) vs ${m.calibration.brier_calibrated} (calibrated). ${m.calibration.used ? "Calibrated confidence is used." : "Vote share is kept."}`),
      m.dropped_features.length ? el("li", {}, `Dropped features: ${m.dropped_features.map((d) => d.feature).join(", ")} (never helped in cross-validation).`) : null,
      isEnsemble(m) ? el("li", {}, `Gradient Boosting: learning rate ${m.gb_params.learning_rate}, ${m.gb_params.max_leaf_nodes} leaves per tree, ${m.gb_params.max_iter} rounds (cross-validated macro F1 ${m.gb_cv_macro_f1.toFixed(3)}).`) : null,
      isEnsemble(m) ? el("li", {}, `LSTM: ${m.deep.lstm.parameters.toLocaleString()} weights, ${m.deep.lstm.epochs} epochs; Transformer: ${m.deep.transformer.parameters.toLocaleString()} weights, ${m.deep.transformer.epochs} epochs. Both read the first ${m.deep.max_len} characters plus ${m.deep.behaviour.length} behaviour numbers; early stopping on a grouped validation set.`) : null,
      el("li", {}, `Approved by ${m.dataset.approved_by || "?"}; dataset fingerprint ${m.dataset.fingerprint.slice(0, 16)}…; scikit-learn ${m.environment.sklearn}${m.environment.tensorflow ? `, TensorFlow ${m.environment.tensorflow}` : ""}.`),
    ]),
  ], { class: isEnsemble(m) ? "intel-wide intel-data" : "" });
}

function limits() {
  return card("Limits you should know", "triangle-alert", [
    el("ul", { class: "intel-facts" }, [
      el("li", {}, "SQL injection and XSS strings are real, public attack payloads. Everything around them (request rates, failed logins, site load) and all Brute Force and DDoS rows come from CyberGuard's simulator, so those scores show how well the model learned the simulator, not the internet."),
      el("li", {}, "Public payload lists are cleaner than real traffic. Expect lower scores on a real website, especially for attacks disguised in new ways."),
      el("li", {}, "The NSL-KDD benchmark uses network connection records, not web requests, so it is a separate test of the same model types, not of the live detector."),
      el("li", {}, "SHAP explains the Random Forest inside the ensemble exactly; the neural networks are explained by their votes and the evidence sentences."),
    ]),
  ], { class: "intel-limits" });
}

// ----------------------------------------------------------------------------- analyze

function analyzer(m) {
  const text = el("textarea", { class: "input analyze-input", rows: 3, maxlength: 2000, spellcheck: "false",
    placeholder: "Type something a user could send, e.g.  ' OR 1=1--   or   O'Brien" });
  const preset = el("select", { class: "input", "aria-label": "Behaviour around the request" },
    Object.entries(m.presets).map(([value, label]) => el("option", { value }, label)));
  const button = el("button", { class: "btn btn--primary", type: "submit" }, [icon("scan-search"), "Analyze"]);
  const out = el("div", { class: "analyze-result", "aria-live": "polite" });
  const examples = el("div", { class: "analyze-examples" }, [["' OR 1=1--", "visitor"], ["<img src=x onerror=alert(1)>", "visitor"],
    ["O'Brien", "visitor"], ["select a size", "visitor"], ["Summer2024!", "failed_logins"], ["", "flood"]].map(([payload, p]) => {
    const chip = el("button", { class: "ip-chip", type: "button" }, payload || `(${m.presets[p]})`);
    chip.addEventListener("click", () => { text.value = payload; preset.value = p; form.requestSubmit(); });
    return chip;
  }));
  const form = el("form", { class: "analyze-form" }, [
    el("label", { class: "field-label" }, "Input"), text,
    el("label", { class: "field-label" }, "Behaviour around it"), preset,
    el("div", { class: "analyze-actions" }, [button, el("span", { class: "muted" }, "Only measured, never run or stored.")]),
    el("div", {}, [el("span", { class: "field-label" }, "Try one:"), examples]),
  ]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setBusy(button, true);
    try {
      const r = await api("/api/ml/analyze", { method: "POST", body: { payload: text.value, preset: preset.value } });
      const riskClass = { Low: "tag--green", Medium: "tag--amber", High: "tag--red", Critical: "tag--red" }[r.risk];
      mount(out, [
        el("div", { class: `analyze-verdict is-${r.label}` }, [
          el("span", { class: "result-label" }, "Prediction"),
          el("strong", {}, r.name),
          el("span", { class: `tag ${riskClass}` }, `Risk ${r.risk_score}/100 · ${r.risk}`),
          el("span", { class: "mono" }, `${r.confidence_kind}: ${pct(r.confidence)}`),
        ]),
        el("ul", { class: "score-list" }, Object.entries(r.scores).map(([c, p]) => el("li", {}, [
          el("span", {}, m.class_names[c]), bar(p, 1, `${m.class_names[c]}: ${pct(p)}`), el("span", { class: "mono" }, pct(p))]))),
        r.votes && Object.keys(r.votes).length > 1 ? el("div", {}, [el("span", { class: "result-label" }, "Each model's vote"),
          el("ul", { class: "vote-list" }, Object.entries(r.votes).map(([key, v]) => el("li", {}, [
            el("span", {}, MODEL_NAMES[key]), el("strong", {}, m.class_names[v.label]),
            el("span", { class: "mono" }, `${pct(v.confidence)} · weight ${v.weight.toFixed(1)}`)])))]) : null,
        r.anomaly ? el("p", { class: `anomaly-line${r.anomaly.is_anomaly ? " is-anomaly" : ""}` }, [icon("radar"),
          `Autoencoder: error ${r.anomaly.score.toFixed(2)}× the threshold τ: ${r.anomaly.is_anomaly ? "unlike normal traffic" : "looks like normal traffic"}.`]) : null,
        r.shap ? el("div", {}, [el("span", { class: "result-label" }, `SHAP: what pushed the Random Forest towards ${m.class_names[r.shap.class]}`),
          el("ul", { class: "shap-list" }, r.shap.contributions.map((c) => el("li", { class: c.shap >= 0 ? "is-up" : "is-down" }, [
            el("span", {}, `${c.label} = ${c.value}`),
            el("span", { class: "mono" }, `${c.shap >= 0 ? "+" : ""}${c.shap.toFixed(3)}`)])))]) : null,
        r.evidence.length ? el("div", {}, [el("span", { class: "result-label" }, r.evidence_title),
          el("ul", { class: "intel-facts" }, r.evidence.map((e) => el("li", {}, e.text)))]) : null,
        el("div", {}, [el("span", { class: "result-label" }, "Recommended action"), el("ul", { class: "intel-facts" }, r.actions.map((a) => el("li", {}, a)))]),
        el("p", { class: "analyze-disclaimer" }, [icon("info"), r.disclaimer]),
      ]);
      refreshIcons();
      applyProgressBars(out);
    } catch (error) {
      toast(error.message, "error");
    } finally {
      setBusy(button, false);
    }
  });
  return card("Analyze a request", "scan-search", [el("div", { class: "analyze-grid" }, [form, out])], { class: "intel-analyze" });
}

function versions(m) {
  if (!m.versions) return null;
  return card("Model versions (admin)", "history", [
    table(["Version", "Trained", "Accuracy", "Macro F1", "Hard-set detection", ""], m.versions.map((v) => el("tr", {}, [
      el("th", { scope: "row" }, `v${v.version}`), el("td", {}, new Date(v.trained_at).toLocaleString()), el("td", {}, pct(v.accuracy)),
      el("td", {}, v.macro_f1.toFixed(3)), el("td", {}, pct(v.hard_detection)),
      el("td", {}, v.is_active ? el("span", { class: "tag tag--lime" }, "Active") : "")]))),
    el("p", { class: "muted intel-note" }, ["Train a new version with ", el("code", {}, "train-model.bat"), "; switch with ", el("code", {}, "python -m app.cli ml-activate N"), "."]),
  ]);
}

function notReady(reason) {
  const text = reason === "file_missing"
    ? "A model version is registered, but its file is missing from ml_models. Train it again."
    : "No model has been trained on this computer yet.";
  return el("div", {}, [
    el("div", { class: "missions-hero" }, [el("div", {}, [el("span", { class: "eyebrow" }, "Operate"), el("h1", {}, "AI Threat Intelligence")])]),
    el("div", { class: "card locked-panel intel-empty" }, [icon("brain-circuit"), el("strong", {}, "No model yet"), el("p", {}, text),
      el("p", {}, ["On the server, double-click ", el("code", {}, "train-model.bat"), " in the CyberGuard folder. It downloads the public data, asks you to approve it, and trains the model (a few minutes). Then reload this page."])]),
  ]);
}

function shadeMatrix() {
  root.querySelectorAll(".cm-cell").forEach((cell) => {
    const share = Number(cell.dataset.share);
    const diagonal = cell.classList.contains("is-diagonal");
    cell.style.setProperty("--shade", String(diagonal ? 0.12 + share * 0.5 : share ? 0.15 + share * 0.6 : 0));
  });
}

async function load() {
  try {
    const m = await api("/api/ml/model");
    if (!m.ready) {
      mount(root, notReady(m.reason));
    } else {
      const grid = isEnsemble(m)
        ? [comparison(m), perClass(m), confusion(m), hardSet(m), autoencoderCard(m), shapCard(m), importance(m),
          benchmarkCard(m), datasetCard(m)]
        : [baselines(m), perClass(m), confusion(m), hardSet(m), importance(m), datasetCard(m)];
      mount(root, [header(m), kpis(m), analyzer(m), el("div", { class: "intel-grid" }, grid), limits(), versions(m)]);
      shadeMatrix();
    }
    root.removeAttribute("aria-busy");
    refreshIcons();
    applyProgressBars(root);
  } catch (error) {
    mount(root, el("div", { class: "card" }, el("p", {}, error.message)));
  }
}

load();

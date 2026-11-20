/** Optional chapter self-check. The server marks answers and sends explanations only after submitting. */

import { api } from "../core/api.js";
import { el, icon, mount } from "../core/dom.js";
import { refreshIcons, toast } from "../core/ui.js";
import { inline } from "../components/blocks.js";
import { showReward } from "../components/reward-reveal.js";

const root = document.getElementById("quiz-app");
const chapter = root.dataset.chapter;

function render(quiz, results = null) {
  const byKey = results ? Object.fromEntries(results.results.map((r) => [r.key, r])) : {};
  const form = el("form", {}, [
    ...quiz.questions.map((q, n) => {
      const marked = byKey[q.key];
      return el("fieldset", { class: "card quiz-question" }, [
        el("div", { class: "quiz-q-head" }, [
          el("h3", {}, [`${n + 1}. `, ...inline(q.prompt)]),
          el("span", { class: "tag tag--muted" }, q.type === "true_false" ? "True / false" : q.type === "scenario" ? "Scenario" : "Multiple choice"),
        ]),
        el("div", { class: "quiz-options" }, q.options.map((option, i) => {
          let cls = "quiz-option";
          if (marked && i === marked.answer) cls += " is-right";
          else if (marked && i === marked.chosen) cls += " is-wrong";
          return el("label", { class: cls }, [
            el("input", { type: "radio", name: q.key, value: i, checked: marked ? marked.chosen === i : false, disabled: Boolean(marked), required: true }),
            el("span", {}, inline(option))]);
        })),
        marked ? el("div", { class: `quiz-explain ${marked.correct ? "is-right" : "is-wrong"}` },
          [el("strong", {}, marked.correct ? "Correct. " : "Not quite. "), ...inline(marked.explanation)]) : null,
      ]);
    }),
    el("div", { class: "quiz-actions" }, results
      ? [el("a", { class: "btn btn--secondary", href: `/academy/course/${quiz.course.slug}` }, "Back to course"),
        el("a", { class: "btn btn--primary", href: `/academy/self-check/${chapter}` }, [icon("rotate-ccw"), "Try again"])]
      : [el("button", { class: "btn btn--primary", type: "submit" }, [icon("send"), "Submit answers"])]),
  ]);

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const answers = {};
    quiz.questions.forEach((q) => {
      const picked = form.querySelector(`input[name="${q.key}"]:checked`);
      if (picked) answers[q.key] = Number(picked.value);
    });
    if (Object.keys(answers).length < quiz.questions.length) { toast("Answer every question first.", "error"); return; }
    try {
      const response = await api(`/api/academy/quizzes/${chapter}`, { method: "POST", body: { answers } });
      render(quiz, response);
      window.scrollTo({ top: 0, behavior: "smooth" });
      await showReward(response.reward);
    } catch (error) { toast(error.message, "error"); }
  });

  mount(root, [
    el("nav", { class: "breadcrumbs" }, [el("a", { href: "/academy" }, "Academy"), icon("chevron-right"),
      el("a", { href: `/academy/course/${quiz.course.slug}` }, quiz.course.title), icon("chevron-right"), el("span", {}, quiz.chapter)]),
    el("div", { class: "page-header" }, el("div", {}, [
      el("span", { class: "eyebrow" }, "Optional self-check"),
      el("h1", {}, quiz.title),
      el("p", {}, `${quiz.questions.length} questions · pass mark ${quiz.pass_mark}% · never blocks your progress${quiz.best !== null ? ` · your best: ${quiz.best}%` : ""}`),
    ])),
    results ? el("div", { class: "card quiz-score" }, [
      el("div", { class: "big-answer" }, `${results.score}%`),
      el("div", {}, [el("strong", {}, results.passed ? "Passed" : "Not passed yet"),
        el("p", { class: "muted" }, results.passed ? "Explanations for every question are below." : `You need ${results.pass_mark}%. Read the explanations and try again.`)]),
    ]) : null,
    form,
  ]);
  root.setAttribute("aria-busy", "false");
  refreshIcons();
}

api(`/api/academy/quizzes/${chapter}`).then((quiz) => render(quiz))
  .catch((error) => mount(root, el("div", { class: "alert alert--error" }, error.message)));

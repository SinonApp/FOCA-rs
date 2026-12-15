// Report preview helper for QA steps. Since Reports v2 the core renders the preview (`report_preview`,
// foca-report) and /p/report-preview shows the returned HTML in a sandboxed iframe (Markdown as source,
// DOCX as an outline). Report content (sections, captions, logo, report language) is covered by the
// foca-report tests and goldens; the UI steps check the contract around it: what the screen asked the
// core for, what the core returned and that exactly this is shown.
//
//   const pv = await previewState(page);
//   pv.opts / pv.fixedTpl / pv.reportId   request of the screen (FOCA.state.rpPrev.key)
//   pv.data                               core answer without the body: fmt, lang, theme, tpl, file_name, result
//   pv.kind, pv.html, pv.text, pv.docx    body of the answer
//   pv.shown                              the iframe holds exactly pv.html and is sandboxed without permissions
//   pv.frameText, pv.frameHtml            what the iframe document shows (innerText, <html lang/data-theme>)
//   pv.info                               the info line above the preview (format · language · theme · pages)
export async function previewState(page, { timeout = 8000 } = {}) {
  await page.waitForFunction(
    () => {
      const p = FOCA.state.rpPrev;
      if (!p || p.loading || !(p.data || p.err)) return false;
      // The screen re-renders after the answer: wait until the body for this answer is in the DOM.
      if (p.err) return !!document.querySelector(".rp-tnote");
      if (p.data.kind === "html") return !!document.querySelector(".rp-iframe");
      if (p.data.kind === "docx") return !!document.querySelector(".rp-docx");
      return !!document.querySelector(".rp-md-src");
    },
    null,
    { timeout },
  );
  const st = await page.evaluate(() => {
    const p = FOCA.state.rpPrev;
    const k = p.key ? JSON.parse(p.key) : [];
    const d = p.data || null;
    const fr = document.querySelector(".rp-iframe");
    return {
      project: k[0],
      reportId: k[1],
      fixedTpl: k[2],
      opts: k[3] || null,
      err: p.err,
      kind: d && d.kind,
      data: d && { fmt: d.fmt, lang: d.lang, theme: d.theme, tpl: d.tpl, file_name: d.file_name, result: d.result },
      html: d && d.html,
      text: d && d.text,
      docx: d && d.docx,
      frame: fr ? { srcdoc: fr.getAttribute("srcdoc"), sandbox: fr.getAttribute("sandbox") } : null,
      info: (document.querySelector(".rp-pinfo") || {}).textContent || "",
    };
  });
  let frameText = "";
  let frameHtml = null;
  if (st.frame) {
    const h = await page.$(".rp-iframe");
    const f = h && (await h.contentFrame());
    if (f) {
      await f.waitForLoadState("domcontentloaded");
      ({ frameText, frameHtml } = await f.evaluate(() => ({
        frameText: document.body ? document.body.innerText : "",
        frameHtml: { lang: document.documentElement.lang, theme: document.documentElement.dataset.theme || "" },
      })));
    }
  }
  const shown = !!st.frame && st.frame.sandbox === "" && st.frame.srcdoc === st.html && !!st.html;
  return { ...st, frameText, frameHtml, shown };
}

// Finding titles of the report rows in the order the core returned them (result.finding_ids).
export const reportTitles = (page, ids) =>
  page.evaluate(ids => ids.map(id => (FOCA.db.findings.find(f => f.id === id) || {}).title || ""), ids);

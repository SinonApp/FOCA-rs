// OCR settings (Tesseract, models on demand) on the signature databases screen, demo backend.
// Without models the switch is off and disabled, every language shows its size and a download
// button, and no ML Kit text is left. Downloading the first language turns OCR on, marks the row
// installed and enables the switch; removing the last model makes it unavailable again. An
// `ocr_needed` scan event offers the download once. EN and UK texts have no Russian leftovers.
// Run: qa/shoot.sh --routes none --out $PWD/qa/out/ocr393 --w 393 --steps $PWD/qa/scenarios/ocr-settings/steps.mjs
//      qa/shoot.sh --routes none --out $PWD/qa/out/ocr360 --w 360 --fs 2 --theme light --steps $PWD/qa/scenarios/ocr-settings/steps.mjs
const res = { ok: 0, fail: 0 };
const check = (label, cond, detail = "") => {
  if (cond) res.ok++;
  else res.fail++;
  console.log(`${cond ? "OK  " : "FAIL"} ${label}${!cond && detail ? " - " + detail : ""}`);
};

export default async (page, { go, prep, W, fsc }) => {
  const tag = `${W}-fs${fsc}`;
  await go("/projects");
  await page.evaluate(async () => {
    localStorage.setItem("foca-welcomed", "1");
    const t = await FOCA.api.terms_get();
    if (!t.accepted) await FOCA.api.terms_accept(t.version);
    const st = FOCA_DEMO_BACKEND._state();
    delete st._ocrLangs;
    st.settings.ocr = { enabled: false, max_pages: 10, max_mb: 15 };
  });
  await prep();
  const open = async () => {
    await page.evaluate(() => FOCA.go("/settings/signatures"));
    await page.waitForTimeout(600);
  };
  const state = () =>
    page.evaluate(() => {
      const rows = [...document.querySelectorAll(".st-ocr-lang")].map(r => ({
        lang: r.dataset.lang,
        text: r.innerText,
        dl: !!r.querySelector('[data-act^="st-ocr-dl:"]'),
        rm: !!r.querySelector('[data-act^="st-ocr-rm:"]'),
      }));
      const tog = document.querySelector('[data-act="st-ocr-tog"]');
      const se = document.scrollingElement;
      return {
        rows,
        togOn: !!tog && (tog.classList.contains("on") || tog.getAttribute("aria-checked") === "true"),
        togDisabled: !!tog && (tog.hasAttribute("disabled") || tog.getAttribute("aria-disabled") === "true"),
        page: document.querySelector(".page").innerText,
        overflow: se.scrollWidth > se.clientWidth + 1,
      };
    });

  // ---- no models ----
  await open();
  let s = await state();
  check(
    `three languages listed (${tag})`,
    s.rows.map(r => r.lang).join() === "ukr,rus,eng",
    JSON.stringify(s.rows),
  );
  check(
    "every language shows its size in MB",
    s.rows.every(r => /\d[.,]\d\s*МБ/.test(r.text)),
    JSON.stringify(s.rows),
  );
  check(
    "download buttons without models",
    s.rows.every(r => r.dl && !r.rm),
  );
  check("OCR switch is off and disabled without models", !s.togOn && s.togDisabled, JSON.stringify(s));
  check("hint names the download hosts", s.page.includes("objects.githubusercontent.com"));
  check("no ML Kit text left", !/ML Kit/i.test(s.page));
  check(`no horizontal overflow (${tag})`, !s.overflow);

  // ---- download the first language ----
  await page.click('[data-act="st-ocr-dl:ukr"]');
  await page.waitForTimeout(800);
  s = await state();
  const ukr = s.rows.find(r => r.lang === "ukr");
  check(
    "downloaded language is marked installed",
    ukr && ukr.rm && /Установлен/.test(ukr.text),
    JSON.stringify(ukr),
  );
  check("first model turns OCR on", s.togOn && !s.togDisabled, JSON.stringify(s));
  const st1 = await page.evaluate(() => FOCA.api.ocr_status());
  check(
    "core status reports ready with ukr",
    st1.ready && st1.installed_langs === "ukr",
    JSON.stringify(st1),
  );

  // ---- switch off and on ----
  await page.click('[data-act="st-ocr-tog"]');
  await page.waitForTimeout(400);
  check("switch turns OCR off", !(await state()).togOn);
  await page.click('[data-act="st-ocr-tog"]');
  await page.waitForTimeout(400);
  check("switch turns OCR back on", (await state()).togOn);

  // ---- remove the model ----
  await page.click('[data-act="st-ocr-rm:ukr"]');
  await page.waitForTimeout(600);
  s = await state();
  check("removing the last model disables the switch", s.togDisabled && !s.togOn, JSON.stringify(s));

  // ---- prompt when a scan is found without models ----
  const snack = await page.evaluate(async () => {
    FOCA_DEMO_BACKEND._emit({ type: "ocr_needed", project: null, name: "scan.pdf" });
    await new Promise(r => setTimeout(r, 300));
    const first = (document.querySelector("#snack, .snack") || {}).innerText || "";
    return { first };
  });
  check("ocr_needed offers the model download", /модели OCR/.test(snack.first), JSON.stringify(snack));

  // ---- EN and UK texts ----
  for (const lang of ["en", "uk"]) {
    await page.evaluate(l => FOCA.i18n.setLang(l), lang);
    await page.waitForTimeout(300);
    await open();
    s = await state();
    const block = await page.evaluate(() => (document.querySelector(".st-ocr-langs") || {}).innerText || "");
    check(`${lang}: language rows have no Russian-only letters`, !/[ыэъё]/i.test(block), block);
    check(
      `${lang}: sizes use the language's unit`,
      lang === "en" ? /MB/.test(block) : /МБ/.test(block),
      block,
    );
  }
  await page.evaluate(() => FOCA.i18n.setLang("ru"));
  console.log(`${res.ok} OK, ${res.fail} FAIL`);
};

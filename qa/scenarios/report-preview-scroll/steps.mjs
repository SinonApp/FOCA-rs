// Report preview scrolls to the very end (demo backend, project with many findings). Since Reports v2
// the core renders the report and the screen shows it in one sandboxed A4 frame: wheel scrolling over the
// frame moves the report inside the frame to its last row and then the page to its bottom, the frame's
// lower edge ends inside the viewport above the gesture-bar inset, the findings table holds every included
// finding (numbered without gaps, no truncated "… N more"), and the same holds at 200 % zoom, where the
// frame scrolls sideways.
// qa/shoot.sh --routes none --out /tmp/x --steps $PWD/qa/scenarios/report-preview-scroll/steps.mjs [--w 360 --theme light --fs 2]
import { previewState } from "../../report-preview.mjs";

export default async (page, { W, fsc, theme, out, prep, go }) => {
  let fails = 0,
    oks = 0;
  const ok = (name, cond, data) => {
    if (cond) oks++;
    else fails++;
    console.log(`${cond ? "OK  " : "FAIL"} ${name}${!cond && data !== undefined ? " - " + JSON.stringify(data) : ""}`);
  };
  const ev = (f, a) => page.evaluate(f, a);
  const wait = ms => page.waitForTimeout(ms);
  const tag = `${W}_fs${fsc || 1}_${theme}`;
  const shot = async n => {
    await wait(300);
    await page.screenshot({ path: `${out}/report-preview-scroll_${n}_${tag}.png` });
  };
  const frame = async () => (await page.$(".rp-iframe")).contentFrame();
  const frameScroll = async () =>
    (await frame()).evaluate(() => {
      const se = document.scrollingElement;
      return { top: Math.round(se.scrollTop), max: se.scrollHeight - se.clientHeight };
    });
  // Scrolls like a user: wheel events over the middle of the visible part of the frame until neither the
  // report inside the frame nor the page moves any more.
  const wheelToEnd = async () => {
    let last = "";
    for (let i = 0; i < 300; i++) {
      const box = await ev(() => {
        const r = document.querySelector(".rp-a4frame").getBoundingClientRect();
        const v = document.querySelector("#viewport").getBoundingClientRect();
        const top = Math.max(r.top, v.top),
          bottom = Math.min(r.bottom, v.bottom);
        return { x: r.left + Math.min(r.width, v.width) / 2, y: (top + bottom) / 2 };
      });
      await page.mouse.move(box.x, box.y);
      await page.mouse.wheel(0, 900);
      await wait(40);
      const pos = JSON.stringify([await ev(() => FOCA.page().scrollTop), (await frameScroll()).top]);
      if (pos === last) break;
      last = pos;
    }
    await wait(300);
  };
  const end = async () => {
    const outer = await ev(() => {
      const pg = FOCA.page();
      const r = document.querySelector(".rp-a4frame").getBoundingClientRect();
      const v = document.querySelector("#viewport").getBoundingClientRect();
      const sc = document.querySelector(".rp-scroll");
      return {
        atBottom: Math.abs(pg.scrollTop + pg.clientHeight - pg.scrollHeight) <= 2,
        frameTop: Math.round(r.top),
        frameBottom: Math.round(r.bottom),
        vpTop: Math.round(v.top),
        vpBottom: Math.round(v.bottom),
        hScroll: sc.scrollWidth - sc.clientWidth,
      };
    });
    const inner = await (await frame()).evaluate(() => {
      const se = document.scrollingElement;
      const rows = [...document.querySelectorAll("tbody tr")];
      const lastRow = rows[rows.length - 1];
      const lr = lastRow ? lastRow.getBoundingClientRect() : null;
      return {
        frameAtEnd: Math.abs(se.scrollTop + se.clientHeight - se.scrollHeight) <= 2,
        lastRowVisible: !!lr && lr.top >= 0 && lr.bottom <= innerHeight + 1,
        nums: rows.map(tr => +tr.cells[0].textContent),
        more: /…\s*(ещё|ще|\d+ more)/.test(document.body.innerText),
      };
    });
    return { ...outer, ...inner };
  };

  await go("/p/report-new");
  await prep();
  await wait(400);
  const included = await ev(() => FOCA.sel.counts().findings.open);
  await ev(() => FOCA.actions["rp-preview"]());
  const pv = await previewState(page);
  ok("the core's HTML is shown in the sandboxed A4 frame", pv.kind === "html" && pv.shown, { kind: pv.kind, err: pv.err });
  ok("the report holds every open finding", pv.data && pv.data.result.total >= included, { total: pv.data && pv.data.result.total, included });
  const fs0 = await frameScroll();
  ok("many findings: the report is longer than the frame", fs0.max > 0, fs0);
  for (const z of [1, 2]) {
    if (z === 2) {
      await ev(() => {
        FOCA.actions["rp-z"]("1");
        FOCA.actions["rp-z"]("1");
      });
      await previewState(page);
      await wait(400);
      await ev(() => (FOCA.page().scrollTop = 0));
      await (await frame()).evaluate(() => (document.scrollingElement.scrollTop = 0));
    }
    await wheelToEnd();
    const e = await end();
    ok(`zoom ${z}: the wheel scrolled the report inside the frame to its end`, e.frameAtEnd && e.lastRowVisible, e);
    ok(`zoom ${z}: the page scrolled to the bottom with the wheel`, e.atBottom, e);
    ok(
      `zoom ${z}: lower edge of the frame inside the viewport`,
      e.frameBottom >= e.vpTop && e.frameBottom <= e.vpBottom,
      { frameBottom: e.frameBottom, vpTop: e.vpTop, vpBottom: e.vpBottom },
    );
    if (z === 1) {
      ok("no truncated table (… N more)", !e.more);
      ok("rows numbered 1..n without gaps", e.nums.length > 0 && e.nums.every((n, i) => n === i + 1), e.nums);
      ok("findings table holds every included finding", e.nums.length === pv.data.result.total, { rows: e.nums.length, total: pv.data.result.total });
    } else {
      ok("zoom 2: the frame scrolls sideways", e.hScroll > 0, e.hScroll);
    }
    await shot(`z${z}_end`);
  }
  await ev(() => FOCA.actions["rp-z"]("0"));
  console.log(`${oks} OK, ${fails} FAIL`);
};

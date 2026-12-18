import { gsap } from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";

gsap.registerPlugin(ScrollTrigger);

/**
 * One motion system for the whole workbench.
 *
 * `startMotion(root)` watches a container and choreographs elements as they
 * mount, so every page gets the same language without per-page wiring:
 *   [data-reveal]  fade + rise, staggered in DOM order (page-enter)
 *   [data-count]   numeric count-up on the element's text node
 *   [data-grow]    bar growth ("x" default, or "y") from the zero baseline
 *   [data-draw]    SVG stroke draw-in
 *   [data-fade]    SVG area fade/rise from the baseline
 *   [data-pulse]   slow live pulse (repeat), e.g. live indicators
 *   [data-hover]   pointer lift micro-interaction
 *   [data-tilt]    subtle 3D tilt + pointer spotlight (sets --mx/--my)
 *   [data-ring]    SVG ring gauge sweep; value is the starting dashoffset
 *   [data-insert]  live-list row: slides in with a highlight when it is
 *                  added after the list first rendered (new data)
 *   [data-marquee] continuous ticker loop (content duplicated by caller)
 *
 * Reveals below the fold wait for ScrollTrigger; they animate opacity only
 * (never visibility) so keyboard focus can still reach them.
 *
 * Only transform/opacity/stroke-dashoffset are animated, so nothing shifts
 * layout. When the user prefers reduced motion nothing is tweened and the
 * markup's final state is what renders.
 */

const DONE = "motionDone";
// Opt-in hooks plus the common page building blocks, so every screen
// gets the same entrance without per-page wiring.
const REVEAL = [
  "[data-reveal]",
  ".workbench > :not(.cc):not(.error)",
  ".maincol > *",
  ".inspector-rail .panel-cell",
  ".inspector-rail > .panel",
].join(",");
const NUMBER = /-?\d[\d,]*(?:\.\d+)?/;

export function prefersReducedMotion() {
  return (
    typeof document !== "undefined" &&
    document.documentElement.dataset.reduceMotion === "true"
  );
}

function fresh<T extends Element>(nodes: Iterable<T>) {
  const out: T[] = [];
  for (const n of nodes) {
    const d = (n as unknown as HTMLElement).dataset;
    if (d && !d[DONE]) {
      d[DONE] = "1";
      out.push(n);
    }
  }
  return out;
}

function collect(root: Element, selector: string) {
  const list = Array.from(root.querySelectorAll(selector));
  if (root.matches(selector)) list.unshift(root);
  return list;
}

function countUp(el: HTMLElement) {
  const node = Array.from(el.childNodes).find(
    (n) => n.nodeType === Node.TEXT_NODE && NUMBER.test(n.nodeValue ?? ""),
  );
  if (!node) return;
  const original = node.nodeValue ?? "";
  const match = original.match(NUMBER);
  if (!match) return;
  const raw = match[0];
  const target = Number(raw.replace(/,/g, ""));
  if (!Number.isFinite(target) || target === 0) return;
  const decimals = raw.includes(".") ? raw.split(".")[1].length : 0;
  const grouped = raw.includes(",");
  const head = original.slice(0, match.index);
  const tail = original.slice((match.index ?? 0) + raw.length);
  const state = { v: 0 };
  gsap.to(state, {
    v: target,
    duration: Math.min(1, 0.5 + Math.log10(Math.abs(target) + 1) * 0.18),
    ease: "power3.out",
    onUpdate() {
      // Only touch the node while React has not replaced its value.
      const value = grouped
        ? state.v.toLocaleString("en-US", {
            minimumFractionDigits: decimals,
            maximumFractionDigits: decimals,
          })
        : state.v.toFixed(decimals);
      node.nodeValue = head + value + tail;
    },
    onComplete() {
      node.nodeValue = original;
    },
    onInterrupt() {
      node.nodeValue = original;
    },
  });
}

function belowFold(el: Element) {
  const top = el.getBoundingClientRect().top;
  return top > (window.innerHeight || 800) * 0.94;
}

function animate(batch: Element[], direct: Set<Element>) {
  // Ancestors that are already revealing carry their children with them.
  const all = fresh(batch.flatMap((r) => collect(r, REVEAL)));
  const reveal = all.filter(
    (el) => !all.some((o) => o !== el && o.contains(el)),
  );
  const now = reveal.filter((el) => !belowFold(el));
  const later = reveal.filter((el) => belowFold(el));
  if (now.length)
    gsap.from(now, {
      autoAlpha: 0,
      y: 14,
      scale: 0.99,
      transformOrigin: "50% 0%",
      duration: 0.45,
      ease: "power3.out",
      // Cap the whole cascade near 0.4s, however many blocks mount at once.
      stagger: { each: Math.min(0.05, 0.4 / now.length), from: "start" },
      clearProps: "transform,opacity,visibility",
    });
  if (later.length) {
    gsap.set(later, { opacity: 0, y: 16 });
    ScrollTrigger.batch(later, {
      start: "top 94%",
      once: true,
      onEnter: (els) =>
        gsap.to(els, {
          opacity: 1,
          y: 0,
          duration: 0.5,
          ease: "power3.out",
          stagger: Math.min(0.06, 0.3 / els.length),
          overwrite: true,
          clearProps: "transform,opacity",
        }),
    });
  }
  const delay = now.length ? 0.12 : 0;

  for (const el of fresh(batch.flatMap((r) => collect(r, "[data-insert]")))) {
    if (!direct.has(el)) continue;
    gsap.fromTo(
      el,
      { x: -18, opacity: 0, "--flash": 1 },
      {
        x: 0,
        opacity: 1,
        "--flash": 0,
        duration: 0.9,
        ease: "expo.out",
        clearProps: "transform,opacity",
      },
    );
  }
  for (const el of fresh(batch.flatMap((r) => collect(r, "[data-ring]")))) {
    const from = Number((el as HTMLElement).dataset.ring);
    if (!Number.isFinite(from)) continue;
    gsap.from(el, {
      strokeDashoffset: from,
      duration: 1.2,
      delay: delay + 0.1,
      ease: "power3.inOut",
    });
  }
  for (const el of fresh(batch.flatMap((r) => collect(r, "[data-marquee]")))) {
    const track = el as HTMLElement;
    const tween = gsap.to(track, {
      xPercent: -50,
      ease: "none",
      duration: Math.max(24, track.children.length * 3.2),
      repeat: -1,
    });
    const host = track.parentElement ?? track;
    const pause = () => tween.pause();
    const play = () => tween.play();
    host.addEventListener("pointerenter", pause);
    host.addEventListener("pointerleave", play);
    host.addEventListener("focusin", pause);
    host.addEventListener("focusout", play);
  }
  for (const el of fresh(batch.flatMap((r) => collect(r, "[data-count]"))))
    gsap.delayedCall(delay, () => countUp(el as HTMLElement));

  const grow = fresh(batch.flatMap((r) => collect(r, "[data-grow]")));
  const growX = grow.filter((g) => (g as HTMLElement).dataset.grow !== "y");
  const growY = grow.filter((g) => (g as HTMLElement).dataset.grow === "y");
  if (growX.length)
    gsap.from(growX, {
      scaleX: 0,
      transformOrigin: "0% 50%",
      duration: 0.6,
      delay,
      ease: "power3.out",
      stagger: Math.min(0.04, 0.3 / growX.length),
      clearProps: "transform",
    });
  if (growY.length)
    gsap.from(growY, {
      scaleY: 0,
      transformOrigin: "50% 100%",
      duration: 0.55,
      delay,
      ease: "power3.out",
      stagger: Math.min(0.012, 0.25 / growY.length),
      clearProps: "transform",
    });

  for (const path of fresh(batch.flatMap((r) => collect(r, "[data-draw]")))) {
    const p = path as SVGGeometryElement;
    const length =
      typeof p.getTotalLength === "function" ? p.getTotalLength() : 0;
    if (!length) continue;
    gsap.fromTo(
      p,
      { strokeDasharray: length, strokeDashoffset: length },
      {
        strokeDashoffset: 0,
        duration: 0.9,
        delay: delay + 0.1,
        ease: "power2.inOut",
        clearProps: "strokeDasharray,strokeDashoffset",
      },
    );
  }
  const fade = fresh(batch.flatMap((r) => collect(r, "[data-fade]")));
  if (fade.length)
    gsap.from(fade, {
      opacity: 0,
      scaleY: 0.3,
      transformOrigin: "50% 100%",
      duration: 0.7,
      delay,
      ease: "power3.out",
      stagger: Math.min(0.08, 0.3 / fade.length),
      clearProps: "transform,opacity",
    });
  for (const el of fresh(batch.flatMap((r) => collect(r, "[data-pulse]"))))
    gsap.to(el, {
      scale: 2.4,
      opacity: 0,
      transformOrigin: "50% 50%",
      duration: 1.8,
      ease: "power2.out",
      repeat: -1,
    });
}

/** Watch `root`, animate what mounts inside it. Returns a cleanup that reverts. */
export function startMotion(root: HTMLElement) {
  const ctx = gsap.context(() => {}, root);
  if (prefersReducedMotion()) {
    root.dataset.motion = "reduced";
    return () => ctx.revert();
  }
  // Mutation callbacks run before paint, so hidden-then-revealed elements
  // never flash at their final state first.
  const run = (batch: Element[]) => {
    const live = batch.filter((n) => n.isConnected);
    if (live.length) ctx.add(() => animate(live, new Set(live)));
  };
  run([root]);
  let sweep = 0;
  const observer = new MutationObserver((records) => {
    const batch: Element[] = [];
    let removed = false;
    for (const r of records) {
      r.addedNodes.forEach((n) => {
        if (n.nodeType === Node.ELEMENT_NODE) batch.push(n as Element);
      });
      if (r.removedNodes.length) removed = true;
    }
    run(batch);
    if (removed && !sweep)
      sweep = requestAnimationFrame(() => {
        sweep = 0;
        // Route changes unmount whole pages; drop their scroll triggers.
        for (const t of ScrollTrigger.getAll()) {
          const el = t.trigger as Element | undefined;
          if (el && !el.isConnected) t.kill();
        }
        ScrollTrigger.refresh();
      });
  });
  observer.observe(root, { childList: true, subtree: true });

  const lift = (e: PointerEvent) => {
    const t = (e.target as Element | null)?.closest?.("[data-hover]");
    if (!t || !root.contains(t)) return;
    const enter = e.type === "pointerover";
    const related = e.relatedTarget as Node | null;
    if (related && t.contains(related)) return;
    gsap.to(t, {
      y: enter ? -2 : 0,
      duration: enter ? 0.25 : 0.35,
      ease: enter ? "power2.out" : "power3.out",
      overwrite: "auto",
    });
  };
  root.addEventListener("pointerover", lift);
  root.addEventListener("pointerout", lift);

  // Tilt: a few degrees toward the pointer plus a spotlight position.
  let tilted: HTMLElement | null = null;
  const tilt = (e: PointerEvent) => {
    if (e.pointerType !== "mouse") return;
    const t = (e.target as Element | null)?.closest?.(
      "[data-tilt]",
    ) as HTMLElement | null;
    if (tilted && tilted !== t) {
      gsap.to(tilted, {
        rotateX: 0,
        rotateY: 0,
        duration: 0.6,
        ease: "power3.out",
        overwrite: "auto",
      });
      tilted = null;
    }
    if (!t || !root.contains(t)) return;
    tilted = t;
    const r = t.getBoundingClientRect();
    const px = (e.clientX - r.left) / r.width;
    const py = (e.clientY - r.top) / r.height;
    t.style.setProperty("--mx", (px * 100).toFixed(1) + "%");
    t.style.setProperty("--my", (py * 100).toFixed(1) + "%");
    gsap.to(t, {
      rotateY: (px - 0.5) * 5,
      rotateX: (0.5 - py) * 5,
      transformPerspective: 900,
      duration: 0.4,
      ease: "power2.out",
      overwrite: "auto",
    });
  };
  const untilt = (e: PointerEvent) => {
    if (!tilted) return;
    const related = e.relatedTarget as Node | null;
    if (related && tilted.contains(related)) return;
    if (!(e.target as Element).closest?.("[data-tilt]")) return;
    gsap.to(tilted, {
      rotateX: 0,
      rotateY: 0,
      duration: 0.6,
      ease: "power3.out",
      overwrite: "auto",
    });
    tilted = null;
  };
  root.addEventListener("pointermove", tilt);
  root.addEventListener("pointerout", untilt);
  return () => {
    observer.disconnect();
    if (sweep) cancelAnimationFrame(sweep);
    root.removeEventListener("pointerover", lift);
    root.removeEventListener("pointerout", lift);
    root.removeEventListener("pointermove", tilt);
    root.removeEventListener("pointerout", untilt);
    ctx.revert();
  };
}

/** Slide-in for drawers and the mobile workspace menu. */
export function slideIn(el: HTMLElement | null, from: "left" | "right") {
  if (!el || prefersReducedMotion()) return () => {};
  const ctx = gsap.context(() => {
    gsap.from(el, {
      xPercent: from === "left" ? -8 : 8,
      autoAlpha: 0,
      duration: 0.38,
      ease: "power3.out",
      clearProps: "transform,opacity,visibility",
    });
    const items = el.querySelectorAll("[data-stagger]");
    if (items.length)
      gsap.from(items, {
        x: from === "left" ? -10 : 10,
        autoAlpha: 0,
        duration: 0.32,
        ease: "power2.out",
        stagger: 0.025,
        delay: 0.08,
        clearProps: "transform,opacity,visibility",
      });
  }, el);
  return () => ctx.revert();
}

/**
 * Sliding active indicator for the sidebar. Follows the link with
 * aria-current="page" as routes change, groups collapse or the nav resizes.
 */
export function navIndicator(nav: HTMLElement | null) {
  if (!nav) return () => {};
  let bar = nav.querySelector<HTMLElement>(":scope > .nav-indicator");
  const owned = !bar;
  if (!bar) {
    bar = document.createElement("span");
    bar.className = "nav-indicator";
    bar.setAttribute("aria-hidden", "true");
    nav.prepend(bar);
  }
  const ind = bar;
  nav.dataset.indicator = "1";
  const reduced = prefersReducedMotion();
  let first = true;
  const place = () => {
    const link = nav.querySelector<HTMLElement>('a[aria-current="page"]');
    if (!link || !link.offsetParent) {
      gsap.to(ind, { opacity: 0, duration: 0.2 });
      return;
    }
    const top = link.offsetTop;
    const props = { y: top, height: link.offsetHeight, opacity: 1 };
    if (first || reduced) {
      gsap.set(ind, props);
      first = false;
    } else
      gsap.to(ind, {
        ...props,
        duration: 0.55,
        ease: "expo.out",
        overwrite: true,
      });
  };
  place();
  const mo = new MutationObserver(place);
  mo.observe(nav, {
    subtree: true,
    attributes: true,
    attributeFilter: ["aria-current", "hidden"],
  });
  const ro =
    typeof ResizeObserver === "undefined" ? null : new ResizeObserver(place);
  ro?.observe(nav);
  return () => {
    mo.disconnect();
    ro?.disconnect();
    gsap.killTweensOf(ind);
    if (owned) ind.remove();
    delete nav.dataset.indicator;
  };
}

/** Entrance timeline for a standalone screen (login, recovery). */
export function enterScreen(root: HTMLElement | null) {
  if (!root || prefersReducedMotion()) return () => {};
  const ctx = gsap.context(() => {
    const tl = gsap.timeline({ defaults: { ease: "expo.out" } });
    tl.from("[data-enter='brand']", { y: 16, autoAlpha: 0, duration: 0.8 })
      .from(
        "[data-enter='headline']",
        { y: 28, autoAlpha: 0, duration: 1.1 },
        "-=0.55",
      )
      .from(
        "[data-enter='item']",
        { y: 14, autoAlpha: 0, duration: 0.7, stagger: 0.07 },
        "-=0.75",
      )
      .from(
        "[data-enter='panel']",
        { x: 24, autoAlpha: 0, duration: 0.9 },
        0.15,
      )
      .from(
        "[data-enter='field']",
        { y: 10, autoAlpha: 0, duration: 0.55, stagger: 0.06 },
        0.45,
      );
    tl.eventCallback("onComplete", () => {
      gsap.set(root.querySelectorAll("[data-enter]"), { clearProps: "all" });
    });
  }, root);
  return () => ctx.revert();
}

/** Brief attention pulse, e.g. when a new critical alert raises a badge. */
export function attention(el: Element | null) {
  if (!el || prefersReducedMotion()) return;
  gsap.fromTo(
    el,
    { scale: 1 },
    { scale: 1.25, duration: 0.18, ease: "power2.out", yoyo: true, repeat: 3 },
  );
}

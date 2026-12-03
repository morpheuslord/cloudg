/* global HL, hairline */
/**
 * Tray: an empty tray balanced on a pin over a plinth, for the report's empty
 * states. The pointer is projected onto the ground and the tray tips toward
 * it, each axis on its own spring, by up to the slider's angle. At rest it
 * leans a little toward its near corner, and one punched dot on its floor
 * says where to look; when the pointer leans it, the rim takes the bright
 * stroke instead. The read-out names the corner it tips toward.
 *
 * Built on the Hairline kernel (MIT, @lucasmarkes/hairline), in its figure
 * format: cloudg's report mounts it through a small hairline() host. HL and
 * hairline are globals the report page provides before this file runs.
 */
const {
  Cam, clamp, facing, fit, hull, open, poly, proj, rad, ringAt, rings, run, unproj,
  spring, stepS, flatDot, mk, place, pointer, put, register, disposer, solid,
} = HL;

const X = 52, Y = 38, WR = 9, WT = 2.4, WH = 13, PIN = 9, PB = 5;
const REST = [-0.18, 0.22]; // the rest lean, as a share of the slider's angle

/** A run of points ordered left to right on screen. */
const LR = (pts) => (pts[0][0] <= pts[pts.length - 1][0] ? pts : pts.slice().reverse());

/** The tray's paths in the leaning camera: `far` before the floor mark, `near` after it. */
function trayPaths(P, front, outer, inner) {
  const far = [
    [poly(hull(ringAt(P, outer, 0).concat(ringAt(P, outer, WH)))), "sil"],
    [poly(ringAt(P, inner, WH)), "nf"],
    [open(ringAt(P, run(inner, (q) => !front(q)), 2.4)), "nf lo"],
  ];
  const iF = LR(ringAt(P, run(inner, front), WH));
  const oT = LR(ringAt(P, run(outer, front), WH));
  const oB = LR(ringAt(P, run(outer, front), 0));
  const near = [
    [poly([...iF, oT[oT.length - 1], ...oB.slice().reverse(), oT[0]]), "fo"],
    [open(oT), "nf lo"],
    [open(iF), "nf rim"],
    [open([oT[0], ...oB, oT[oT.length - 1]]), "nf sil"],
  ];
  return { far, near };
}

/** The camera P0, tipped by u degrees about y and v degrees about x at the pin's head. */
function leaning(P0, u, v) {
  const cu = Math.cos(rad(u)), su = Math.sin(rad(u)), cv = Math.cos(rad(v)), sv = Math.sin(rad(v));
  return (x, y, z) => {
    const x1 = x * cu + z * su, z1 = -x * su + z * cu;
    return P0(x1, y * cv - z1 * sv, y * sv + z1 * cv);
  };
}

/** The drawn tray: its fixed plinth and pin, the paths it redraws, and its two springs. */
class Tray {
  constructor(svg, amp) {
    this.amp = amp;
    this.C = Cam(45, 0.5, 1.72);
    const reach = Math.sin(rad(14)) * X;
    fit(this.C, [[-X, -Y, -PIN - PB], [X, Y, -PIN - PB], [X, -Y, WH + reach], [-X, Y, WH + reach]], 200, 168);
    this.P0 = proj(this.C);
    this.front = facing(this.C);

    // The plinth and the pin never move; the tray turns about the pin's head
    const g = mk("g", {}, svg);
    const [pr, pi] = rings(-X + 10, -Y + 10, X - 10, Y - 10, 8, 1.8);
    put(solid(g), prism0(this.P0, this.front, pr, pi, -PIN - PB, -PIN));
    const [nr, ni] = rings(-4, -4, 4, 4, 4, 1);
    put(solid(g), prism0(this.P0, this.front, nr, ni, -PIN, 0));

    this.outer = rings(-X, -Y, X, Y, WR, WT)[0];
    this.inner = rings(-X + WT, -Y + WT, X - WT, Y - WT, WR - WT, WT)[0];
    this.farEls = [0, 1, 2].map(() => mk("path", {}, g));
    this.mark = flatDot(g, this.C, 1.9, "dot");
    this.nearEls = [0, 1, 2, 3].map(() => mk("path", {}, g));

    this.lean = { u: spring(REST[0] * amp), v: spring(REST[1] * amp) };
    this.drawn = [NaN, NaN];
    this.corner = "rest";
    this.last = null;
  }

  /** Redraw the tray for the springs' current lean, unless it has not moved. */
  draw() {
    const u = this.lean.u.x, v = this.lean.v.x;
    if (Math.abs(u - this.drawn[0]) < 0.01 && Math.abs(v - this.drawn[1]) < 0.01) return;
    this.drawn = [u, v];
    const P = leaning(this.P0, u, v);
    const paths = trayPaths(P, this.front, this.outer, this.inner);
    // .at() rather than [i]: the path lists and their elements are the same length
    paths.far.forEach(([d, cls], i) => {
      const el = this.farEls.at(i);
      el.setAttribute("d", d);
      el.setAttribute("class", cls);
    });
    const rim = this.corner === "rest" ? "nf" : "nf hi";
    paths.near.forEach(([d, cls], i) => {
      const el = this.nearEls.at(i);
      el.setAttribute("d", d);
      el.setAttribute("class", cls === "nf rim" ? rim : cls);
    });
    place(this.mark, P(X * 0.34, -Y * 0.2, 0.2));
  }

  /** Point the springs at the pointer's corner, or back at rest when p is null. */
  aim(p, read) {
    this.last = p;
    if (!p) {
      this.corner = "rest";
      this.lean.u.t = REST[0] * this.amp;
      this.lean.v.t = REST[1] * this.amp;
    } else {
      // The pointer lands on the ground plane, which never moves, so the hit cannot flicker
      const [wx, wy] = unproj(this.C, p[0], p[1], 0);
      const sx = clamp(wx / X, -1, 1), sy = clamp(wy / Y, -1, 1);
      this.corner = (sy < 0 ? "n" : "s") + (sx < 0 ? "w" : "e");
      this.lean.u.t = -sx * this.amp;
      this.lean.v.t = sy * this.amp;
    }
    this.mark.setAttribute("class", this.corner === "rest" ? "dot" : "dot m");
    read.textContent = this.corner;
    this.drawn = [NaN, NaN];
  }
}

function mount({ stage, svg, read }, value) {
  const bag = disposer();
  const tray = new Tray(svg, value);

  const B = register(stage, (dt) => {
    const a = stepS(tray.lean.u, dt), b = stepS(tray.lean.v, dt);
    tray.draw();
    return a || b;
  });
  bag.add(B.unregister);
  tray.draw();

  const aim = (p) => {
    tray.aim(p, read);
    B.wake();
  };
  read.textContent = "rest";
  bag.add(pointer(stage, { move: aim, leave: () => aim(null) }));
  bag.add(() => svg.replaceChildren());

  return {
    set: (val) => { tray.amp = val; aim(tray.last); },
    destroy: bag.dispose,
  };
}

/** A solid that does not lean: the kernel's prism, under its own name to keep the two cameras apart. */
function prism0(P, front, ring, inner, z0, z1) {
  return HL.prism(P, front, ring, inner, z0, z1);
}

hairline({
  name: "tray",
  means: "An empty tray balanced on a pin: it tips toward the pointer and settles back when the pointer leaves.",
  rules: [1, 3, 5, 8],
  range: [4, 9, 14],
  tour: [[140, 150], [262, 150], [214, 214], null],
  mount,
});

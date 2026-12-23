// MR-585 F2: when the frozen list of front routes (bin/guard-events.mjs FRONT_COMBINATIONS) narrows, a test of a dropped
// route stays registered and is reported as a skip that names the route and the reason. It is never left out and never
// passes. Every Linux and macOS tool route was listed before 1.0.0-rc.4 froze the list, so on those two systems a tool route
// with the front off is a dropped route. On any other system the front never ran: no reason is returned, and the caller
// keeps its earlier behaviour there.
import { FRONT_COMBINATIONS, frontIsOn, isGuardEvent } from "../../bin/guard-events.mjs";

/** The systems the front runs on. */
const FRONT_SYSTEMS = Object.freeze(["linux", "darwin"]);

/** The route name of a command line, as the frozen list writes it: <host>/<system>/<entry or plugin>. */
export function routeName(args, platform = process.platform) {
  const plugin = args[0] === "plugin";
  return [plugin ? args[1] : args[0], platform, plugin ? "plugin" : "entry"].join("/");
}

/**
 * The skip reason for a test of this command line's route, or false when the front is on for it (the test runs) or the
 * system never had the front (the caller decides).
 */
export function droppedRouteSkip(args, platform = process.platform) {
  // Only a guard tool event whose route is absent from the frozen list is a dropped route (Fable F2 review note 1).
  if (!FRONT_SYSTEMS.includes(platform) || !isGuardEvent(args) || frontIsOn(args, platform)) return false;
  if (FRONT_COMBINATIONS.includes(routeName(args, platform))) return false;
  return "route " + routeName(args, platform) + " not supported in 1.0.0-rc.4 (MR-584/MR-585); front coverage is 1.0.0-rc.4 test debt";
}

/**
 * MR-586 addendum 11 item 2 and addendum 12 (Coordinator, 20 Dec 2026): the skip reason for a row, or a part of a row, whose
 * route is the PLUGIN route (`plugin claude-code <event>`), whatever its event. droppedRouteSkip above answers for guard tool
 * events only (isGuardEvent), so it gives no reason for a plugin SessionStart, Stop or SessionEnd. This one asks the frozen list
 * alone: the reason when <host>/<system>/plugin is absent from FRONT_COMBINATIONS on a system the front runs on; false while
 * the route is listed (the row runs and is asserted, as the Cursor arm of hook.test.mjs KI 60/61), on a system that never had
 * the front (the caller decides), and for a command line that is not a plugin one. Nothing is hard-coded: when the list
 * changes, the answer changes with it.
 */
/**
 * MR-586 addendum 18 (Coordinator, 20 Dec 2026): the F2 named skip of a row's launch.sh PART that has no 1.0.0-rc.4 body (the
 * three fail-open rows of route.test.mjs: d76be608, a0f314d8, 2be29a3d). The plugin route is ruled dropped, so the part is an F2
 * skip by the ruling, in the F2 wording, whether or not bin/guard-events.mjs FRONT_COMBINATIONS still names the route in this
 * tree (on 20 Dec 2026 it does: the other plugin parts, which have bodies, still follow the list through droppedPluginRouteSkip).
 * False on a system that never had the front.
 */
export function pluginPartWithoutBodySkip(args, platform = process.platform) {
  if (args[0] !== "plugin" || !FRONT_SYSTEMS.includes(platform)) return false;
  return "route " + routeName(args, platform) + " not supported in 1.0.0-rc.4 (MR-584/MR-585); front coverage is 1.0.0-rc.4 test debt. The launch.sh part of this row has no 1.0.0-rc.4 body (MR-586 addendum 18). Skipped, not passed";
}

export function droppedPluginRouteSkip(args, platform = process.platform) {
  if (args[0] !== "plugin" || !FRONT_SYSTEMS.includes(platform)) return false;
  if (FRONT_COMBINATIONS.includes(routeName(args, platform))) return false;
  return "route " + routeName(args, platform) + " not supported in 1.0.0-rc.4 (MR-584/MR-585); front coverage is 1.0.0-rc.4 test debt";
}

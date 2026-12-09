/** Private implementation marker only. It grants no State/Facts authentication. */
export const PAGED_LOGICAL_FIELD=Symbol('private-paged-logical-field');
export const isPagedLogicalField=(value:unknown):boolean=>
  value!==null&&typeof value==='object'&&(value as {[PAGED_LOGICAL_FIELD]?:unknown})[PAGED_LOGICAL_FIELD]===true;

// PCQ-200-01 structural (Coordinator 121321Z): every close-budget checkpoint on pack at close's path, with the reviewers' unit
// ids it covers (Astra-Review 115107Z "R:", Astra-Sec 111902Z "S:"), and every reviewer unit that is covered otherwise. The
// packclose-03 "map" row checks this file against the source (each id at exactly one call site), against the sweeps (each id
// observed), and against both lists (each unit id accounted for). deadline-path-table.mjs prints PCQ-200-01-DEADLINE-PATH-02
// from it. `file` is under packages/mcp-gateway/src.
export const CHECKPOINTS = {
  'storage-generation': { file: 'storage-generation.ts', unit: 'requireStorageGeneration: the configured binding against the history and the side files', units: ['S:A3'] },
  'storage-generation.proof': { file: 'storage-generation.ts', unit: 'the publication proof (admittedSince: a scan of the admissions), asked only on the refusal path', units: ['R:G1', 'S:A4'] },
  'barrier-index': { file: 'dispatch-files.ts', unit: 'openBarrierIndex: the listing of the whole record directory', units: ['R:B1', 'S:B1'] },
  'barrier-index.group': { file: 'dispatch-files.ts', unit: 'scanRoot: grouping the listed names by legacy stem', units: ['R:B1', 'S:B1'] },
  'barrier-index.stem': { file: 'dispatch-files.ts', unit: 'scanRoot: each legacy stem (its conversion plan, then its conversion)', units: ['R:B2', 'S:B2', 'S:B4'] },
  'barrier-folder': { file: 'dispatch-files.ts', unit: "folderEntries: one operation's barrier folder listing (conversion, family, recovery, read-back)", units: ['R:B3', 'R:H1', 'S:B2', 'S:C8', 'S:E5'] },
  'barrier-index.union': { file: 'dispatch-files.ts', unit: "openBarrierIndex: the union with the still-active index's refusals", units: ['R:B4', 'S:B4'] },
  'barrier-index.fallback': { file: 'dispatch-files.ts', unit: 'refusedHere: a fresh root listing when no open index matches the directory', units: ['R:H1', 'S:C8', 'S:E5'] },
  'recover': { file: 'pack.ts', unit: 'packStorage: recovery (§4.4) as a whole', units: [] },
  'namespace': { file: 'packed-namespace.ts', unit: 'loadNamespace: the high-water record, then the stream of packed/', units: ['R:R1', 'R:N1', 'S:C1', 'S:C2', 'S:D1'] },
  'namespace.dense': { file: 'packed-namespace.ts', unit: 'loadNamespace: the highest final index (and, with no high-water record above the allowance, the refusal density scan)', units: ['R:N2', 'S:C1', 'S:D1'] },
  'namespace.dense.scan': { file: 'packed-namespace.ts', unit: 'loadNamespace: the density scan of the final indexes 1..highest', units: ['R:N2', 'S:C1', 'S:D1'] },
  'namespace.sort': { file: 'packed-namespace.ts', unit: 'loadNamespace: the name sort', units: ['R:N3', 'S:C1', 'S:D1'] },
  'namespace.stat': { file: 'packed-namespace.ts', unit: 'loadNamespace: lstat of every name', units: ['R:N4', 'S:C1', 'S:D1'] },
  'recover.temporaries': { file: 'pack.ts', unit: 'recover: selecting the temporaries (their removal is mandatory)', units: ['R:R2', 'S:C2'] },
  'recover.group': { file: 'pack.ts', unit: 'recover: grouping the namespace by sequence number', units: ['R:R3', 'S:C3'] },
  'root-index': { file: 'pack.ts', unit: 'rootIndex: the record-directory listing', units: ['R:R3', 'R:X1', 'S:C3', 'S:E3'] },
  'root-index.group': { file: 'pack.ts', unit: 'rootIndex: grouping the listed names by operation stem', units: ['R:R3', 'R:X2', 'S:C3', 'S:E3'] },
  'recover.sort': { file: 'pack.ts', unit: 'recover: materializing and sorting the sequence groups', units: ['R:R4', 'S:C4'] },
  'recover.sequence': { file: 'pack.ts', unit: 'recover: each sequence (committed-pending, missing segment, pending only, uncommitted segment)', units: ['R:R4', 'S:C4', 'S:C5', 'S:C6'] },
  'decode': { file: 'pack.ts', unit: "decode: the slot's storage ids (a scan of every history event), then the bounded segment decode", units: ['R:D1', 'R:R5', 'S:C6', 'S:C7', 'S:D9'] },
  'item.holds': { file: 'pack.ts', unit: 'itemStillHolds: one decoded item against disk and history', units: ['R:R5', 'S:C6', 'S:C8'] },
  'item': { file: 'pack.ts', unit: "itemFor: one operation's eligibility and family", units: ['R:R5', 'S:C8', 'S:E5'] },
  'item.permit': { file: 'pack.ts', unit: "family: a used permit's slot generations (a scan of every history event)", units: ['R:H2', 'R:R5', 'S:C8', 'S:E5'] },
  'item.retention': { file: 'pack.ts', unit: 'itemFor: retentionAt (a scan of the history to the final position)', units: ['R:H3', 'R:R5', 'S:C8', 'S:E5'] },
  'namespace.links': { file: 'pack.ts', unit: 'packStorage: the post-recovery link-count pass', units: ['R:P1', 'S:D2'] },
  'agreement': { file: 'packed-namespace.ts', unit: 'checkAgreement: selecting the receipt, marker and high-water records', units: ['R:A1', 'S:D3'] },
  'agreement.read': { file: 'packed-namespace.ts', unit: 'checkAgreement: reading and parsing each record', units: ['R:A1', 'S:D3'] },
  'agreement.indexes': { file: 'packed-namespace.ts', unit: 'checkAgreement: the final indexes by sequence, in one pass (no search per sequence)', units: ['R:A2', 'S:D4'] },
  'agreement.receipts': { file: 'packed-namespace.ts', unit: 'checkAgreement: each record against its final index (rule 1)', units: ['R:A2', 'S:D4'] },
  'agreement.rounds': { file: 'packed-namespace.ts', unit: 'checkAgreement: grouping the records by sequence (rules 2, 3)', units: ['R:A3', 'S:D5'] },
  'agreement.rounds.groups': { file: 'packed-namespace.ts', unit: 'checkAgreement: each sequence group, its removal and prune rounds (rules 2, 3)', units: ['R:A3', 'S:D5'] },
  'agreement.generation': { file: 'packed-namespace.ts', unit: "checkAgreement: the slot's current generation (a scan of every history event)", units: ['R:A4', 'S:D6'] },
  'agreement.binding': { file: 'packed-namespace.ts', unit: 'checkAgreement: building the binding list (every parsed record plus high-water)', units: ['R:A4', 'S:D6'] },
  'agreement.binding.validate': { file: 'packed-namespace.ts', unit: 'checkAgreement: validating each binding record (§10.1)', units: ['R:A5', 'S:D6'] },
  'pairs': { file: 'pack.ts', unit: 'committedPairs: grouping segments and finals', units: ['R:J1', 'S:D7'] },
  'pairs.join': { file: 'pack.ts', unit: 'committedPairs: the pair rows', units: ['R:J1', 'S:D7'] },
  'pairs.seqs': { file: 'pack.ts', unit: 'committedPairs: the final-sequence set', units: ['R:J1', 'S:D7'] },
  'proven': { file: 'pack.ts', unit: 'packStorage: every pair proven under this lease is still final (ruling 3)', units: ['S:D8'] },
  'pair': { file: 'pack.ts', unit: 'packStorage: each committed pair (proof reuse, or a full check through decode)', units: ['S:D9'] },
  'missing-merge': { file: 'pack.ts', unit: 'packStorage: merging the recovered missing operations', units: ['S:E1'] },
  'census': { file: 'storage-census.ts', callSites: 2, unit: 'storageCensus: the admitted-call map', units: ['R:S1', 'S:E2'] },
  'census.root': { file: 'storage-census.ts', unit: 'storageCensus: the record-directory stream', units: ['R:S2', 'S:E2'] },
  'census.barriers': { file: 'storage-census.ts', unit: 'storageCensus: the barriers/ stream', units: ['R:S3', 'S:E2'] },
  'admissions': { file: 'pack.ts', unit: 'packStorage: materializing the admission keys', units: ['S:E4'] },
  'admissions.sort': { file: 'pack.ts', unit: 'packStorage: sorting the admission keys', units: ['R:Q1', 'S:E4'] },
  'admission': { file: 'pack.ts', unit: 'packStorage: each admission key, before the skip test', units: ['R:Q2', 'S:E4'] },
  'next-seq': { file: 'pack.ts', unit: 'packStorage: the next sequence number (a pass over the loaded namespace)', units: ['S:E6'] },
  'encode.item': { file: 'pack.ts', unit: 'packStorage: each selected item, encoded alone', units: ['S:F1'] },
  'encode.batch': { file: 'pack.ts', unit: 'packStorage: the same item encoded with the open batch', units: ['S:F2'] },
  'publish': { file: 'pack.ts', unit: 'flush: one batch publication, admitted here and then mandatory', units: ['R:U1', 'S:F3'] },
};

/** Reviewer units covered without a checkpoint of their own, and why. */
export const OTHERWISE = {
  // RULING B3-E-06 (Coordinator 131349Z): the budget starts at the host callback's entry; Core's units come before it.
  'R:C1': 'B3-E-06', 'R:C2': 'B3-E-06', 'R:C3': 'B3-E-06', 'R:C4': 'B3-E-06', 'S:A1': 'B3-E-06', 'S:A2': 'B3-E-06',
  'S:B3': "MANDATORY: one stem's links, checks and unlinks (fixed by FOLDER_LIMIT) once its conversion has started (convertMoves)",
  'S:C9': 'MANDATORY: the rebuilt pending index and the recovery commit, once every item has been checked',
  'S:F4': 'MANDATORY: inside an admitted publication; its read-back helpers are observed and never stop it (U1)',
  'S:F5': 'MANDATORY: inside an admitted publication (decode, currentness, commit)',
  'S:F6': 'MANDATORY: the unsuccessful-publication cleanup (no checkpoint; runs on any failure before the commit)',
};

/** Every unit id of the two complete lists. */
export const REVIEWER_UNITS = [
  ...['C1', 'C2', 'C3', 'C4', 'G1', 'B1', 'B2', 'B3', 'B4', 'R1', 'R2', 'R3', 'R4', 'R5', 'N1', 'N2', 'N3', 'N4', 'P1', 'A1', 'A2', 'A3', 'A4', 'A5', 'J1',
    'D1', 'X1', 'X2', 'H1', 'H2', 'H3', 'S1', 'S2', 'S3', 'Q1', 'Q2', 'U1'].map((u) => `R:${u}`),
  ...['A1', 'A2', 'A3', 'A4', 'B1', 'B2', 'B3', 'B4', 'C1', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7', 'C8', 'C9', 'D1', 'D2', 'D3', 'D4', 'D5', 'D6', 'D7', 'D8', 'D9',
    'E1', 'E2', 'E3', 'E4', 'E5', 'E6', 'F1', 'F2', 'F3', 'F4', 'F5', 'F6'].map((u) => `S:${u}`),
];

const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const OWNER1_UID = "owner_alice";
const OWNER1_EMAIL = "alice@gmail.com";
const OWNER2_UID = "owner_budi";
const OWNER2_EMAIL = "budi@gmail.com";
const EMP1_UID = "emp_sari";
const EMP1_EMAIL = "sari@gmail.com";
const EMP2_UID = "emp_andi";
const EMP2_EMAIL = "andi@gmail.com";
const OUTSIDER_UID = "outsider_999";
const LAUNDRY_ID = "laundry_omega_1";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function owner1Db() {
  return testEnv.authenticatedContext(OWNER1_UID, { email: OWNER1_EMAIL, email_verified: true }).firestore();
}
function owner2Db() {
  return testEnv.authenticatedContext(OWNER2_UID, { email: OWNER2_EMAIL, email_verified: true }).firestore();
}
function emp1Db() {
  return testEnv.authenticatedContext(EMP1_UID, { email: EMP1_EMAIL, email_verified: true }).firestore();
}
function emp2Db() {
  return testEnv.authenticatedContext(EMP2_UID, { email: EMP2_EMAIL, email_verified: true }).firestore();
}
function outsiderDb() {
  return testEnv.authenticatedContext(OUTSIDER_UID, { email: "outsider@gmail.com", email_verified: true }).firestore();
}

function nowPast() {
  return new Date(Date.now() - 2000);
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: { rules, host: emulatorHost, port: emulatorPort },
  });
});

after(async () => {
  if (testEnv) await testEnv.cleanup();
});

beforeEach(async () => {
  if (testEnv) await testEnv.clearFirestore();
});

test("Unauthenticated users cannot read or write any collection", async () => {
  const unauth = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauth.collection("laundries").get());
  await assertFails(unauth.collection("users").doc(OWNER1_UID).get());
  await assertFails(
    unauth.collection("laundries").doc(LAUNDRY_ID).set({
      name: "Hack",
      ownerUids: [OWNER1_UID],
      memberUids: [OWNER1_UID],
      createdByUid: OWNER1_UID,
      createdAt: nowPast(),
      updatedAt: nowPast(),
    })
  );
});

test("Owner creates profile, laundry, and member in batch; privilege escalation blocked", async () => {
  const db = owner1Db();
  const ts = nowPast();

  // Reject self-assigned role on initial user profile create
  await assertFails(
    db.collection("users").doc(OWNER1_UID).set({
      uid: OWNER1_UID,
      email: OWNER1_EMAIL,
      displayName: "Alice",
      role: "OWNER",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Valid initial profile create
  await assertSucceeds(
    db.collection("users").doc(OWNER1_UID).set({
      uid: OWNER1_UID,
      email: OWNER1_EMAIL,
      displayName: "Alice",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Batch create laundry + member + bind user profile
  const batch = db.batch();
  batch.set(db.collection("laundries").doc(LAUNDRY_ID), {
    name: "Kasir Omega",
    ownerUids: [OWNER1_UID],
    memberUids: [OWNER1_UID],
    createdByUid: OWNER1_UID,
    createdAt: ts,
    updatedAt: ts,
  });
  batch.set(db.collection("laundries").doc(LAUNDRY_ID).collection("members").doc(OWNER1_UID), {
    uid: OWNER1_UID,
    laundryId: LAUNDRY_ID,
    email: OWNER1_EMAIL,
    name: "Alice",
    role: "OWNER",
    memberUids: [OWNER1_UID],
    ownerUids: [OWNER1_UID],
    createdAt: ts,
    updatedAt: ts,
  });
  batch.update(db.collection("users").doc(OWNER1_UID), {
    laundryId: LAUNDRY_ID,
    laundryName: "Kasir Omega",
    role: "OWNER",
    updatedAt: ts,
  });
  await assertSucceeds(batch.commit());
});

test("Multi-owner & employee invites: verified email joins with assigned role; spoofed email fails", async () => {
  const ts = nowPast();
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const adminDb = ctx.firestore();
    await adminDb.collection("laundries").doc(LAUNDRY_ID).set({
      name: "Kasir Omega",
      ownerUids: [OWNER1_UID],
      memberUids: [OWNER1_UID],
      createdByUid: OWNER1_UID,
      createdAt: ts,
      updatedAt: ts,
    });
    await adminDb.collection("users").doc(OWNER2_UID).set({
      uid: OWNER2_UID,
      email: OWNER2_EMAIL,
      displayName: "Budi",
      createdAt: ts,
      updatedAt: ts,
    });
  });

  // Owner1 creates invite for Owner2 as second OWNER
  const invId = "inv_owner2";
  await assertSucceeds(
    owner1Db().collection("invites").doc(invId).set({
      laundryId: LAUNDRY_ID,
      laundryName: "Kasir Omega",
      invitedEmail: OWNER2_EMAIL,
      memberName: "Budi",
      role: "OWNER",
      status: "PENDING",
      invitedByUid: OWNER1_UID,
      ownerUids: [OWNER1_UID],
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Unverified email spoofing must fail
  const spoofDb = testEnv.authenticatedContext(OWNER2_UID, { email: OWNER2_EMAIL, email_verified: false }).firestore();
  await assertFails(spoofDb.collection("invites").where("invitedEmail", "==", OWNER2_EMAIL).get());

  // Verified Owner2 queries and accepts invite atomically
  const db2 = owner2Db();
  await assertSucceeds(db2.collection("invites").where("invitedEmail", "==", OWNER2_EMAIL).get());
  const joinBatch = db2.batch();
  joinBatch.update(db2.collection("invites").doc(invId), {
    status: "ACCEPTED",
    acceptedByUid: OWNER2_UID,
    updatedAt: nowPast(),
  });
  joinBatch.update(db2.collection("laundries").doc(LAUNDRY_ID), {
    ownerUids: [OWNER1_UID, OWNER2_UID],
    memberUids: [OWNER1_UID, OWNER2_UID],
    lastJoinInviteId: invId,
    updatedAt: nowPast(),
  });
  joinBatch.set(db2.collection("laundries").doc(LAUNDRY_ID).collection("members").doc(OWNER2_UID), {
    uid: OWNER2_UID,
    laundryId: LAUNDRY_ID,
    email: OWNER2_EMAIL,
    name: "Budi",
    role: "OWNER",
    memberUids: [OWNER1_UID, OWNER2_UID],
    ownerUids: [OWNER1_UID, OWNER2_UID],
    inviteId: invId,
    createdAt: ts,
    updatedAt: ts,
  });
  joinBatch.update(db2.collection("users").doc(OWNER2_UID), {
    laundryId: LAUNDRY_ID,
    laundryName: "Kasir Omega",
    role: "OWNER",
    updatedAt: ts,
  });
  await assertSucceeds(joinBatch.commit());
});

test("Role isolation: employee sees only own order income, never expenses or other employees' income; outsider blocked", async () => {
  const ts = nowPast();
  const owners = [OWNER1_UID, OWNER2_UID];
  const members = [OWNER1_UID, OWNER2_UID, EMP1_UID, EMP2_UID];

  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const adminDb = ctx.firestore();
    await adminDb.collection("laundries").doc(LAUNDRY_ID).set({
      name: "Kasir Omega",
      ownerUids: owners,
      memberUids: members,
      createdByUid: OWNER1_UID,
      createdAt: ts,
      updatedAt: ts,
    });
    await adminDb.collection("laundries").doc(LAUNDRY_ID).collection("services").doc("svc_1").set({
      laundryId: LAUNDRY_ID,
      name: "Cuci kiloan",
      price: 15000,
      unit: "kg",
      active: true,
      memberUids: members,
      ownerUids: owners,
      createdAt: ts,
      updatedAt: ts,
    });
    await adminDb.collection("laundries").doc(LAUNDRY_ID).collection("orders").doc("ord_emp1").set({
      laundryId: LAUNDRY_ID,
      orderNumber: "OMG-001",
      customerId: "cust_1",
      customerName: "Budi",
      customerPhone: "08123456789",
      items: [{ serviceId: "svc_1", serviceName: "Cuci kiloan", unit: "kg", unitPrice: 15000, quantity: 3, subtotal: 45000 }],
      itemsSummary: "Cuci kiloan · 3 kg",
      notes: "",
      totalAmount: 45000,
      paidAmount: 20000,
      status: "PROCESSING",
      paymentStatus: "PARTIAL",
      orderDateKey: "2026-12-04",
      createdByUid: EMP1_UID,
      createdByName: "Sari",
      memberUids: members,
      ownerUids: owners,
      createdAt: ts,
      updatedAt: ts,
    });
    await adminDb.collection("laundries").doc(LAUNDRY_ID).collection("finance_entries").doc("fin_emp1_pay").set({
      laundryId: LAUNDRY_ID,
      type: "INCOME",
      source: "ORDER_PAYMENT",
      amount: 20000,
      description: "DP Pesanan OMG-001 (Budi)",
      dateKey: "2026-12-04",
      orderId: "ord_emp1",
      orderNumber: "OMG-001",
      customerName: "Budi",
      orderCreatedByUid: EMP1_UID,
      createdByUid: EMP1_UID,
      createdByName: "Sari",
      ownerUids: owners,
      visibleToUids: [...owners, EMP1_UID],
      createdAt: ts,
      updatedAt: ts,
    });
    await adminDb.collection("laundries").doc(LAUNDRY_ID).collection("finance_entries").doc("fin_expense").set({
      laundryId: LAUNDRY_ID,
      type: "EXPENSE",
      source: "EXPENSE",
      amount: 120000,
      description: "Beli deterjen",
      dateKey: "2026-12-04",
      createdByUid: OWNER1_UID,
      createdByName: "Alice",
      ownerUids: owners,
      visibleToUids: owners,
      createdAt: ts,
      updatedAt: ts,
    });
  });

  // Employee cannot modify services (Owner only)
  await assertFails(
    emp1Db().collection("laundries").doc(LAUNDRY_ID).collection("services").doc("svc_1").update({
      price: 5000,
      updatedAt: nowPast(),
    })
  );

  // Employee can update order status & partial payment + record ORDER_PAYMENT in batch
  const e1 = emp1Db();
  const payBatch = e1.batch();
  payBatch.update(e1.collection("laundries").doc(LAUNDRY_ID).collection("orders").doc("ord_emp1"), {
    status: "READY",
    paidAmount: 45000,
    paymentStatus: "PAID",
    updatedAt: nowPast(),
  });
  payBatch.set(e1.collection("laundries").doc(LAUNDRY_ID).collection("finance_entries").doc("fin_emp1_pay2"), {
    laundryId: LAUNDRY_ID,
    type: "INCOME",
    source: "ORDER_PAYMENT",
    amount: 25000,
    description: "Pelunasan OMG-001 (Budi)",
    dateKey: "2026-12-04",
    orderId: "ord_emp1",
    orderNumber: "OMG-001",
    customerName: "Budi",
    orderCreatedByUid: EMP1_UID,
    createdByUid: EMP1_UID,
    createdByName: "Sari",
    ownerUids: owners,
    visibleToUids: [...owners, EMP1_UID],
    createdAt: ts,
    updatedAt: ts,
  });
  await assertSucceeds(payBatch.commit());

  // Employee cannot create an EXPENSE entry
  await assertFails(
    e1.collection("laundries").doc(LAUNDRY_ID).collection("finance_entries").doc("fin_bad_exp").set({
      laundryId: LAUNDRY_ID,
      type: "EXPENSE",
      source: "EXPENSE",
      amount: 10000,
      description: "Unauthorized",
      dateKey: "2026-12-04",
      createdByUid: EMP1_UID,
      createdByName: "Sari",
      ownerUids: owners,
      visibleToUids: owners,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Employee1 can query visibleToUids containing EMP1_UID (sees own order payments only)
  const emp1Snap = await assertSucceeds(
    e1.collection("laundries").doc(LAUNDRY_ID).collection("finance_entries")
      .where("visibleToUids", "array-contains", EMP1_UID)
      .get()
  );
  if (emp1Snap.size !== 2) {
    throw new Error(`Expected 2 finance entries for EMP1, got ${emp1Snap.size}`);
  }

  // Employee2 cannot read EMP1's order payment or Owner's expense
  await assertFails(
    emp2Db().collection("laundries").doc(LAUNDRY_ID).collection("finance_entries").doc("fin_emp1_pay").get()
  );
  await assertFails(
    emp2Db().collection("laundries").doc(LAUNDRY_ID).collection("finance_entries").doc("fin_expense").get()
  );

  // Both Owners can query all finance entries
  const owner2Snap = await assertSucceeds(
    owner2Db().collection("laundries").doc(LAUNDRY_ID).collection("finance_entries")
      .where("visibleToUids", "array-contains", OWNER2_UID)
      .get()
  );
  if (owner2Snap.size !== 3) {
    throw new Error(`Expected 3 finance entries for OWNER2, got ${owner2Snap.size}`);
  }

  // Outsider from another laundry cannot read orders, services, or finance entries
  const out = outsiderDb();
  await assertFails(out.collection("laundries").doc(LAUNDRY_ID).get());
  await assertFails(out.collection("laundries").doc(LAUNDRY_ID).collection("orders").get());
  await assertFails(
    out.collection("laundries").doc(LAUNDRY_ID).collection("orders")
      .where("memberUids", "array-contains", OWNER1_UID)
      .get()
  );
  await assertFails(
    out.collection("laundries").doc(LAUNDRY_ID).collection("orders").doc("ord_emp1").get()
  );
});

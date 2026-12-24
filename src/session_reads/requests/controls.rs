use super::*;
use command_result::Result as Output;
use CommandFailure as Failure;
use DecisionPageStatus as PageStatus;

pub(super) fn init(
    db: &Connection,
    source: &str,
    scope: &str,
    target: &DecisionTarget,
) -> Result<(), Status> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS request_source(id INTEGER PRIMARY KEY CHECK(id=1),source TEXT,scope TEXT,target BLOB);
    CREATE TABLE IF NOT EXISTS request_ops(
      actor BLOB NOT NULL, op TEXT NOT NULL, delegation BLOB NOT NULL, fence BLOB NOT NULL,
      revision BLOB NOT NULL, nonce BLOB NOT NULL, approval BLOB NOT NULL, effect INTEGER,
      PRIMARY KEY(actor,op));

    CREATE TABLE IF NOT EXISTS request_facts(seq INTEGER PRIMARY KEY, actor BLOB NOT NULL,
      settled INTEGER NOT NULL, fact BLOB NOT NULL);
    CREATE INDEX IF NOT EXISTS request_history ON request_facts(actor,seq);").map_err(unavailable)?;
    let tx = db.unchecked_transaction().map_err(unavailable)?;
    if !tx
        .prepare("SELECT * FROM request_ops LIMIT 0")
        .map_err(unavailable)?
        .column_names()
        .contains(&"released")
    {
        // Existing uncertain claims remain exclusive across the schema upgrade.
        tx.execute_batch(
            "ALTER TABLE request_ops ADD COLUMN released INTEGER NOT NULL DEFAULT 0;
             DROP INDEX IF EXISTS request_winner;",
        )
        .map_err(unavailable)?;
    }
    tx.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS request_winner ON request_ops(revision)
        WHERE effect IS NOT NULL AND released=0;",
    )
    .map_err(unavailable)?;
    tx.commit().map_err(unavailable)?;
    let target = target.encode_to_vec();
    db.execute(
        "INSERT OR IGNORE INTO request_source VALUES(1,?1,?2,?3)",
        params![source, scope, target],
    )
    .map_err(unavailable)?;
    if !db
        .query_row(
            "SELECT source=?1 AND scope=?2 AND target=?3 FROM request_source WHERE id=1",
            params![source, scope, target],
            |r| r.get::<_, bool>(0),
        )
        .map_err(unavailable)?
    {
        return Err(invalid());
    }
    Ok(())
}

enum Call {
    Prepare(Command),
    Commit(Approval),
    Lookup(OperationKey),
}
fn refused(f: Failure) -> Output {
    Output::Failure(f.into())
}
fn receipt(command: Command, effect: Effect) -> Output {
    Output::Receipt(CommandReceipt {
        command: Some(command),
        effect: effect.into(),
    })
}

struct Saved {
    approval: Vec<u8>,
    nonce: Vec<u8>,
    effect: Option<i32>,
    delegation: Vec<u8>,
    fence: Vec<u8>,
}

impl Source {
    async fn invoke(&self, actor: Peer, call: Call) -> Result<Response<CommandResult>, Status> {
        let (access, result) = self
            .run({
                let actor = actor.clone();
                move |source, state| {
                    let access = source.access(&actor)?;
                    let result = source.control(state, &actor, &access, call)?;
                    Ok((access, result))
                }
            })
            .await?;
        if self.access(&actor)? != access {
            return Err(denied());
        }
        Ok(Response::new(CommandResult {
            result: Some(result),
            review_detail: None,
            compaction: None,
        }))
    }

    fn control(
        &self,
        state: &mut State,
        actor: &Peer,
        access: &Access,
        call: Call,
    ) -> Result<Output, Status> {
        let Some(delegation) = &access.delegation else {
            return Ok(refused(Failure::Denied));
        };
        if !access.review {
            return Ok(refused(Failure::Denied));
        }
        let key = match &call {
            Call::Prepare(cmd) => cmd.key.as_ref(),
            Call::Commit(a) => a.command.as_ref().and_then(|cmd| cmd.key.as_ref()),
            Call::Lookup(key) => Some(key),
        };
        let Some(op) = key
            .map(|k| k.operation_id.as_str())
            .filter(|id| bounded(id.as_bytes()) && !id.chars().any(char::is_control))
        else {
            return Ok(refused(Failure::Invalid));
        };
        let saved = state
            .db
            .query_row(
                "SELECT approval,nonce,effect,delegation,fence FROM request_ops
             WHERE actor=?1 AND op=?2",
                params![actor.0, op],
                |r| {
                    Ok(Saved {
                        approval: r.get(0)?,
                        nonce: r.get(1)?,
                        effect: r.get(2)?,
                        delegation: r.get(3)?,
                        fence: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(unavailable)?;
        let command = if let Some(s) = &saved {
            if s.delegation != *delegation || s.fence != access.fence {
                return Ok(refused(Failure::Denied));
            }
            let prior = Approval::decode(s.approval.as_slice()).map_err(unavailable)?;
            let original = prior.command.as_ref().ok_or_else(|| unavailable(()))?;
            match &call {
                Call::Prepare(c) if c != original => return Ok(refused(Failure::Conflict)),
                Call::Commit(a) if a != &prior => return Ok(refused(Failure::Conflict)),
                _ => {}
            }
            if let Some(effect) = s.effect {
                return Ok(receipt(
                    original.clone(),
                    Effect::try_from(effect).map_err(unavailable)?,
                ));
            }
            if prior.expires_unix_ms <= (self.0.clock)() as u64 {
                return Ok(refused(Failure::Expired));
            }
            original.clone()
        } else if let Call::Prepare(c) = &call {
            c.clone()
        } else {
            return Ok(refused(Failure::NotFound));
        };
        let Some(command::Action::DecideRequest(decide)) = &command.action else {
            return Ok(refused(Failure::Unsupported));
        };
        let Some(request) = &decide.request else {
            return Ok(refused(Failure::Invalid));
        };
        if request.source_id != self.0.source || request.target.as_ref() != Some(&self.0.target) {
            return Ok(refused(Failure::Stale));
        }
        let Some(seq) = state.active(request) else {
            return Ok(refused(Failure::Stale));
        };
        let row = &state.rows[&seq];
        let Some(witness) = &row.witness else {
            return Ok(refused(Failure::Unsupported));
        };
        if row.pending.capability() != RequestCapability::Decide
            || !row.pending.allowed.contains(&decide.decision)
        {
            return Ok(refused(Failure::Denied));
        }
        let expiry = row.pending.expires_unix_ms.unwrap_or(i64::MAX);
        if expiry <= (self.0.clock)() {
            return Ok(refused(Failure::Expired));
        }
        if saved.as_ref().is_some_and(|s| s.nonce != row.nonce)
            || self.0.adapter.current(request).as_ref() != Some(witness)
        {
            return Ok(refused(Failure::Stale));
        }
        let Some(saved) = saved else {
            let approval = Approval {
                command: Some(command.clone()),
                intent: opaque()?,
                expires_unix_ms: expiry.min((self.0.clock)() + 30_000) as u64,
            };
            state
                .db
                .execute(
                    "INSERT INTO request_ops(actor,op,delegation,fence,revision,nonce,approval) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        actor.0,
                        op,
                        delegation,
                        access.fence,
                        request.encode_to_vec(),
                        row.nonce,
                        approval.encode_to_vec()
                    ],
                )
                .map_err(unavailable)?;
            return Ok(Output::Prepared(approval));
        };
        let approval = Approval::decode(saved.approval.as_slice()).map_err(unavailable)?;
        if !matches!(call, Call::Commit(_)) {
            return Ok(Output::Prepared(approval));
        }

        // Persist uncertainty before crossing the native boundary, even across process loss.
        let won = state
            .db
            .execute(
                "UPDATE OR IGNORE request_ops SET effect=?1
             WHERE actor=?2 AND op=?3 AND effect IS NULL",
                params![Effect::Unknown as i32, actor.0, op],
            )
            .map_err(unavailable)?;
        if won != 1 {
            return Ok(refused(Failure::Conflict));
        }
        if self.access(actor).ok().as_ref() != Some(access)
            || approval.expires_unix_ms <= (self.0.clock)() as u64
        {
            // This refusal belongs to the operation. The native request is still pending.
            state
                .db
                .execute(
                    "UPDATE request_ops SET effect=?1,released=1 WHERE actor=?2 AND op=?3",
                    params![Effect::Refused as i32, actor.0, op],
                )
                .map_err(unavailable)?;
            return Ok(receipt(command, Effect::Refused));
        }
        let answer = self.0.adapter.answer(request, witness, decide.decision());
        let effect = match answer {
            Answer::Applied => Effect::Confirmed,
            Answer::Stale => Effect::Refused,
            Answer::Unknown => Effect::Unknown,
        };
        let tx = state.db.transaction().map_err(unavailable)?;
        if effect == Effect::Confirmed {
            let fact = DecisionFact {
                event_id: opaque()?,
                target: request.target.clone(),
                kind: DecisionKind::Permission.into(),
                outcome: if decide.decision() == PermissionDecision::AllowOnce {
                    DecisionOutcome::AllowedOnce
                } else {
                    DecisionOutcome::Denied
                }
                .into(),
                settled_unix_ms: (self.0.clock)(),
                display_actor: None,
                evidence: Some(DecisionEvidence {
                    request: Some(request.clone()),
                    actor_ref: actor.0.clone(),
                    delegation_ref: Some(delegation.clone()),
                }),
            };
            tx.execute(
                "INSERT INTO request_facts(actor,settled,fact) VALUES(?1,?2,?3)",
                params![actor.0, fact.settled_unix_ms, fact.encode_to_vec()],
            )
            .map_err(unavailable)?;
        }
        tx.execute(
            "UPDATE request_ops SET effect=?1 WHERE actor=?2 AND op=?3",
            params![effect as i32, actor.0, op],
        )
        .map_err(unavailable)?;
        tx.commit().map_err(unavailable)?;
        state.change(request_change::Change::Removed(request.clone()), Some(seq));
        self.0.wake.send_replace(());
        Ok(receipt(command, effect))
    }
}

#[tonic::async_trait]
impl rpc::controls_server::Controls for Source {
    async fn prepare(&self, req: Request<Command>) -> Result<Response<CommandResult>, Status> {
        self.invoke(peer(&req)?, Call::Prepare(req.into_inner()))
            .await
    }
    async fn commit(&self, req: Request<Approval>) -> Result<Response<CommandResult>, Status> {
        self.invoke(peer(&req)?, Call::Commit(req.into_inner()))
            .await
    }
    async fn lookup(&self, req: Request<OperationKey>) -> Result<Response<CommandResult>, Status> {
        self.invoke(peer(&req)?, Call::Lookup(req.into_inner()))
            .await
    }
}

fn page(status: PageStatus) -> DecisionPage {
    DecisionPage {
        status: status.into(),
        ..Default::default()
    }
}

#[tonic::async_trait]
impl rpc::decision_history_server::DecisionHistory for Source {
    async fn page(
        &self,
        req: Request<DecisionPageRequest>,
    ) -> Result<Response<DecisionPage>, Status> {
        let actor = peer(&req)?;
        let access = self.access(&actor)?;
        let mut query = req.into_inner();
        if !access.history
            || query.source_id != self.0.source
            || query.filter.as_ref().is_some_and(|t| t != &self.0.target)
        {
            return Ok(Response::new(page(PageStatus::Denied)));
        }
        let a = actor.clone();
        let rights = access.clone();
        let result = self
            .run(move |source, state| {
                const MONTH: i64 = 30 * 86_400_000;
                if !(1..=50).contains(&query.page_size) || query.cursor.len() > 4096 {
                    return Ok(page(PageStatus::Invalid));
                }
                let cursor = std::mem::take(&mut query.cursor);
                let (before, from, until) = if cursor.is_empty() {
                    let end = (source.0.clock)() + 1;
                    match (query.from_unix_ms, query.until_unix_ms) {
                        (None, None) => (i64::MAX, end - MONTH, end),
                        (Some(start), Some(stop))
                            if start >= 0 && stop > start && stop - start <= MONTH =>
                        {
                            (i64::MAX, start, stop)
                        }
                        _ => return Ok(page(PageStatus::Invalid)),
                    }
                } else {
                    match state.resolve(&a, &rights, &cursor) {
                        Some(Position::History {
                            before,
                            from,
                            until,
                            query: original,
                        }) if original == query => (before, from, until),
                        _ => return Ok(page(PageStatus::ResetRequired)),
                    }
                };
                let mut out = page(PageStatus::Complete);
                out.source_id = query.source_id.clone();
                let mut last = before;
                {
                    let mut stmt = state
                        .db
                        .prepare(
                            "SELECT seq,fact FROM request_facts WHERE actor=?1 AND seq<?2
                     AND settled>=?3 AND settled<?4 ORDER BY seq DESC LIMIT ?5",
                        )
                        .map_err(unavailable)?;
                    let mut rows = stmt
                        .query(params![a.0, before, from, until, query.page_size + 1])
                        .map_err(unavailable)?;
                    while let Some(row) = rows.next().map_err(unavailable)? {
                        let bytes: Vec<u8> = row.get(1).map_err(unavailable)?;
                        if out.facts.len() == query.page_size as usize
                            || out.encoded_len() + bytes.len() + 64 > MAX_FRAME
                        {
                            out.status = PageStatus::More.into();
                            break;
                        }
                        last = row.get(0).map_err(unavailable)?;
                        out.facts
                            .push(DecisionFact::decode(bytes.as_slice()).map_err(unavailable)?);
                    }
                }
                if out.status() == PageStatus::More {
                    out.next_cursor = state.token(
                        &a,
                        &rights,
                        Position::History {
                            before: last,
                            from,
                            until,
                            query,
                        },
                    )?;
                }
                Ok(out)
            })
            .await?;
        if self.access(&actor).ok().as_ref() != Some(&access) {
            return Ok(Response::new(page(PageStatus::Denied)));
        }
        Ok(Response::new(result))
    }
}

use super::*;
use request_change::Change;
use request_frame::Frame;
use request_selection::Position as Input;

impl State {
    pub(super) fn change(&mut self, change: Change, retired: Option<u64>) {
        self.seq += 1;
        if let Some(key) = retired {
            self.rows.get_mut(&key).unwrap().retired = Some(self.seq);
        }
        self.changes.push_back(Delta {
            seq: self.seq,
            at: Instant::now(),
            change,
            retired,
        });
        self.prune();
    }

    fn floor(&self) -> u64 {
        self.changes.front().map_or(self.seq, |c| c.seq - 1)
    }
}

fn project(mut row: PendingRequest, access: &Access) -> PendingRequest {
    if !access.review {
        for fact in &mut row.policy_facts {
            fact.fact = Some(policy_fact::Fact::WorkspaceRelation(
                WorkspaceRelation::Withheld.into(),
            ));
        }
    }
    if access.delegation.is_none() || row.expires_unix_ms.is_some_and(|expiry| expiry <= now()) {
        row.capability = RequestCapability::ObserveOnly.into();
        row.allowed.clear();
    }
    row
}

impl Source {
    /// Publish a new native revision. A replacement must first retire the old one.
    pub async fn publish(&self, mut row: PendingRequest) -> Result<(), Status> {
        self.run(move |source, state| {
            let key = row.request.as_ref().ok_or_else(invalid)?;
            if key.source_id != source.0.source
                || key.target.as_ref() != Some(&source.0.target)
                || !bounded(&key.request_id)
                || !bounded(&key.revision)
                || row.encoded_len() > 4096
                || !row.policy_facts.is_empty()
                || row.allowed.len() > 2
                || row.allowed.iter().any(|&v| {
                    !matches!(
                        PermissionDecision::try_from(v),
                        Ok(PermissionDecision::AllowOnce | PermissionDecision::Deny)
                    )
                })
            {
                return Err(invalid());
            }
            if state.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM request_ops WHERE revision=?1 AND effect IS NOT NULL AND released=0)",
                [key.encode_to_vec()], |r| r.get::<_,bool>(0),
            ).map_err(unavailable)? {
                return Err(Status::already_exists("request already claimed"));
            }
            let witness = source.0.adapter.current(key);
            let file = row.action() == ReviewAction::Read
                && row.scope.as_ref().is_some_and(|s| {
                    s.extent() == request_scope::Extent::SingleRequest
                        && s.resource() == request_scope::Resource::File
                        && bounded(&s.resource_ref)
                });
            let relation = witness
                .as_ref()
                .map_or(WorkspaceRelation::Unavailable, |w| w.relation);
            if file {
                row.policy_facts.push(PolicyFact {
                    fact: Some(policy_fact::Fact::WorkspaceRelation(relation.into())),
                });
            }
            if row.capability() != RequestCapability::Decide
                || !file
                || !matches!(
                    relation,
                    WorkspaceRelation::Inside | WorkspaceRelation::Outside
                )
                || row.allowed.is_empty()
            {
                row.capability = RequestCapability::ObserveOnly.into();
                row.allowed.clear();
            } else {
                row.capability = RequestCapability::Decide.into();
            }
            if let Some(existing) = state.rows.values().find(|v| {
                v.retired.is_none()
                    && v.pending
                        .request
                        .as_ref()
                        .is_some_and(|r| r.request_id == key.request_id)
            }) {
                return if existing.pending == row && existing.witness == witness {
                    Ok(())
                } else {
                    Err(Status::already_exists("retire prior revision first"))
                };
            }
            if state.rows.values().filter(|r| r.retired.is_none()).count() >= MAX_PENDING {
                return Err(Status::resource_exhausted("pending request limit"));
            }
            let nonce = opaque()?;
            state.change(Change::Upsert(row.clone()), None);
            state.rows.insert(
                state.seq,
                Row {
                    pending: row,
                    witness,
                    retired: None,
                    nonce,
                },
            );
            source.0.wake.send_replace(());
            Ok(())
        })
        .await
    }

    pub async fn withdraw_decision(&self, key: RequestRef) -> Result<(), Status> {
        self.run(move |source, state| {
            let seq = state.active(&key).ok_or_else(invalid)?;
            let mut row = state.rows[&seq].pending.clone();
            row.capability = RequestCapability::ObserveOnly.into();
            row.allowed.clear();
            let nonce = opaque()?;
            state.change(Change::DecisionWithdrawn(key), Some(seq));
            state.rows.insert(
                state.seq,
                Row {
                    pending: row,
                    witness: None,
                    retired: None,
                    nonce,
                },
            );
            source.0.wake.send_replace(());
            Ok(())
        })
        .await
    }

    pub async fn remove(&self, key: RequestRef) -> Result<(), Status> {
        self.run(move |source, state| {
            let seq = state.active(&key).ok_or_else(invalid)?;
            state.change(Change::Removed(key), Some(seq));
            source.0.wake.send_replace(());
            Ok(())
        })
        .await
    }
}

struct Watch {
    source: Source,
    actor: Peer,
    access: Access,
    size: usize,
    step: Step,
    wake: tokio::sync::watch::Receiver<()>,
}
enum Step {
    Start(Option<Input>),
    Snapshot(u64, u64),
    Live {
        last: u64,
        token: Vec<u8>,
        ready_at: Option<u64>,
    },
    End,
}

impl Watch {
    fn poll(&mut self, state: &mut State) -> Result<Option<Frame>, Status> {
        let reset = || Some(Frame::Gap(RequestGap::ResetRequired.into()));
        if self.source.access(&self.actor)? != self.access {
            self.step = Step::End;
            return Ok(reset());
        }
        let mut step = std::mem::replace(&mut self.step, Step::End);
        if let Step::Start(input) = step {
            step = match input {
                None => Step::Snapshot(state.seq, u64::MAX),
                Some(Input::Before(token)) => {
                    match state.resolve(&self.actor, &self.access, &token) {
                        Some(Position::Snapshot { cut, before }) => Step::Snapshot(cut, before),
                        _ => return Ok(reset()),
                    }
                }
                Some(Input::After(token)) => match state.resolve(&self.actor, &self.access, &token)
                {
                    Some(Position::Live(last)) => Step::Live {
                        last,
                        token,
                        ready_at: Some(state.seq),
                    },
                    _ => return Ok(reset()),
                },
            };
        }
        let frame = match step {
            Step::Snapshot(cut, before) => {
                if cut < state.floor() {
                    return Ok(Some(Frame::Gap(RequestGap::Retention.into())));
                }
                let mut page = RequestSnapshot::default();
                let mut last = before;
                for (&seq, row) in state.rows.range(..before).rev() {
                    if seq > cut || row.retired.is_some_and(|end| end <= cut) {
                        continue;
                    }
                    if page.pending.len() == self.size
                        || page.encoded_len() + row.pending.encoded_len() + 64 > MAX_FRAME
                    {
                        page.next_before = state.token(
                            &self.actor,
                            &self.access,
                            Position::Snapshot { cut, before: last },
                        )?;
                        break;
                    }
                    page.pending
                        .push(project(row.pending.clone(), &self.access));
                    last = seq;
                }
                if page.next_before.is_empty() {
                    let token = state.token(&self.actor, &self.access, Position::Live(cut))?;
                    self.step = Step::Live {
                        last: cut,
                        token,
                        ready_at: Some(cut),
                    };
                }
                Frame::Snapshot(page)
            }
            Step::Live {
                last,
                token,
                ready_at,
            } => {
                if last < state.floor() {
                    let gap = if ready_at.is_some() {
                        RequestGap::Retention
                    } else {
                        RequestGap::Lagged
                    };
                    return Ok(Some(Frame::Gap(gap.into())));
                }
                if ready_at == Some(last) {
                    self.step = Step::Live {
                        last,
                        token: token.clone(),
                        ready_at: None,
                    };
                    Frame::Ready(RequestReady { after: token })
                } else if let Some(delta) = state.changes.iter().find(|d| d.seq > last) {
                    let seq = delta.seq;
                    let change = match delta.change.clone() {
                        Change::Upsert(row) => Change::Upsert(project(row, &self.access)),
                        other => other,
                    };
                    let after = state.token(&self.actor, &self.access, Position::Live(seq))?;
                    self.step = Step::Live {
                        last: seq,
                        token: after.clone(),
                        ready_at,
                    };
                    Frame::Change(RequestChange {
                        after,
                        change: Some(change),
                    })
                } else {
                    self.step = Step::Live {
                        last,
                        token,
                        ready_at,
                    };
                    return Ok(None);
                }
            }
            _ => unreachable!(),
        };
        Ok(Some(frame))
    }

    async fn next(mut self) -> Result<Option<(RequestFrame, Self)>, Status> {
        while !matches!(self.step, Step::End) {
            let source = self.source.clone();
            let (returned, frame) = source
                .run(move |_, state| {
                    let frame = self.poll(state)?;
                    Ok((self, frame))
                })
                .await?;
            self = returned;
            if let Some(mut frame) = frame {
                if self.source.access(&self.actor)? != self.access {
                    self.step = Step::End;
                    frame = Frame::Gap(RequestGap::ResetRequired.into());
                }
                return Ok(Some((RequestFrame { frame: Some(frame) }, self)));
            }
            tokio::select! {
                _ = self.wake.changed() => (),
                _ = tokio::time::sleep(Duration::from_secs(1)) => (),
            }
        }
        Ok(None)
    }
}

#[tonic::async_trait]
impl rpc::requests_server::Requests for Source {
    type WatchStream =
        std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<RequestFrame, Status>> + Send>>;
    async fn watch(
        &self,
        req: Request<RequestSelection>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let actor = peer(&req)?;
        let access = self.access(&actor)?;
        let selection = req.into_inner();
        if selection.source_id != self.0.source || selection.scope_id != self.0.scope {
            return Err(denied());
        }
        if selection.page_size > 50 {
            return Err(invalid());
        }
        let stream = Watch {
            source: self.clone(),
            actor,
            access,
            size: if selection.page_size == 0 {
                50
            } else {
                selection.page_size as usize
            },
            step: Step::Start(selection.position),
            wake: self.0.wake.subscribe(),
        };
        Ok(Response::new(Box::pin(futures_util::stream::try_unfold(
            stream,
            Watch::next,
        ))))
    }
}

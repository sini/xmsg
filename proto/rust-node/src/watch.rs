//! Notifications wake readers. The collector remains the replay authority.
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;

pub const BUFFER: usize = 4;

pub struct Batch<T> {
    pub frames: Vec<T>,
    pub more: bool,
    pub terminal: bool,
}

pub fn subscribe<T: Send + 'static>(
    mut changes: broadcast::Receiver<()>,
    mut read: impl FnMut() -> Result<Batch<T>, Status> + Send + 'static,
    lagged: T,
) -> ReceiverStream<Result<T, Status>> {
    let (tx, rx) = mpsc::channel(BUFFER);
    tokio::spawn(async move {
        loop {
            let batch = match read() {
                Ok(batch) => batch,
                Err(error) => {
                    let _ = tx.send(Err(error)).await;
                    return;
                }
            };
            for frame in batch.frames {
                if tx.send(Ok(frame)).await.is_err() {
                    return;
                }
            }
            if batch.terminal {
                return;
            }
            if batch.more {
                continue;
            }
            tokio::select! {
                _ = tx.closed() => return,
                update = changes.recv() => match update {
                    Ok(()) => (),
                    Err(broadcast::error::RecvError::Closed) => return,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = tx.send(Ok(lagged)).await;
                        return;
                    }
                }
            }
        }
    });
    ReceiverStream::new(rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_stream::StreamExt;

    #[tokio::test]
    async fn stalled_consumer_drains_bounded_output_then_one_terminal_gap() {
        let (notify, changes) = broadcast::channel(BUFFER);
        let (started, ready) = tokio::sync::oneshot::channel();
        let mut once = Some(started);
        let mut stream = subscribe(
            changes,
            move || {
                once.take()
                    .expect("lag must terminate before a second read")
                    .send(())
                    .unwrap();
                Ok(Batch {
                    frames: (0..=BUFFER).collect(),
                    more: false,
                    terminal: false,
                })
            },
            usize::MAX,
        );
        ready.await.unwrap();
        assert_eq!(stream.as_ref().len(), BUFFER);
        for _ in 0..=BUFFER {
            notify.send(()).unwrap();
        }
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            for n in 0..=BUFFER {
                assert_eq!(stream.next().await.unwrap().unwrap(), n);
            }
            assert_eq!(stream.next().await.unwrap().unwrap(), usize::MAX);
            assert!(stream.next().await.is_none());
        })
        .await
        .unwrap();
    }
}

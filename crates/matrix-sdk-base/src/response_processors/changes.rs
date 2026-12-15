// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
// Copyright 2025 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use eyeball::SharedObservable;
use matrix_sdk_common::timer;
use ruma::{
    OwnedUserId,
    events::{GlobalAccountDataEventType, ignored_user_list::IgnoredUserListEvent},
    serde::Raw,
};
use tokio::sync::MutexGuard;
use tracing::{error, instrument, trace};

use super::Context;
use crate::{
    Result, StoreError,
    store::{BaseStateStore, StateStoreExt as _},
};

/// Save the [`StateChanges`] from the [`Context`] inside the [`BaseStateStore`]
/// only! The changes aren't applied on the in-memory rooms.
#[instrument(skip_all)]
pub async fn save_only(
    context: Context,
    state_store: &BaseStateStore,
    state_store_guard: &MutexGuard<'_, ()>,
) -> Result<()> {
    let _timer = timer!(tracing::Level::TRACE, "_method");

    let mut context = context;
    take_outside_marks(&mut context, state_store);
    save_changes(&context, state_store, state_store_guard, None).await?;
    broadcast_room_info_notable_updates(&context, state_store, state_store_guard)?;

    Ok(())
}

/// Save the [`StateChanges`] from the [`Context`] inside the
/// [`BaseStateStore`], and apply them on the in-memory rooms.
#[instrument(skip_all)]
pub async fn save_and_apply(
    context: Context,
    state_store: &BaseStateStore,
    state_store_guard: &MutexGuard<'_, ()>,
    ignore_user_list_changes: &SharedObservable<Vec<OwnedUserId>>,
    sync_token: Option<String>,
) -> Result<()> {
    save_and_apply_noting(
        context,
        state_store,
        state_store_guard,
        ignore_user_list_changes,
        sync_token,
        || {},
    )
    .await
}

/// Changed for Dirac: [`save_and_apply`], calling `applied` as soon as the
/// changes are saved and applied in memory, before anything that can fail or
/// be cancelled after that.
pub async fn save_and_apply_noting(
    context: Context,
    state_store: &BaseStateStore,
    state_store_guard: &MutexGuard<'_, ()>,
    ignore_user_list_changes: &SharedObservable<Vec<OwnedUserId>>,
    sync_token: Option<String>,
    applied: impl FnOnce(),
) -> Result<()> {
    let _timer = timer!(tracing::Level::TRACE, "_method");

    trace!("ready to submit changes to store");

    let previous_ignored_user_list =
        state_store.get_account_data_event_static().await.ok().flatten();

    let mut context = context;
    take_outside_marks(&mut context, state_store);
    save_changes(&context, state_store, state_store_guard, sync_token).await?;
    apply_changes(&context, ignore_user_list_changes, previous_ignored_user_list);
    applied();
    broadcast_room_info_notable_updates(&context, state_store, state_store_guard)?;

    trace!("applied changes");

    Ok(())
}

/// Changed for Dirac: the room infos about to be saved were copied before
/// now, perhaps before a mark of their members made outside the state
/// store's lock (`Room::mark_members_missing`): they take it in, so that what
/// is saved does not lose it. A mark made after this is taken in when the
/// infos are applied in memory (`Room::update_room_info_with_store_guard`).
fn take_outside_marks(context: &mut Context, state_store: &BaseStateStore) {
    for (room_id, room_info) in &mut context.state_changes.room_infos {
        if let Some(room) = state_store.room(room_id) {
            room.take_outside_member_marks(room_info);
        }
    }
}

async fn save_changes(
    context: &Context,
    state_store: &BaseStateStore,
    state_store_guard: &MutexGuard<'_, ()>,
    sync_token: Option<String>,
) -> Result<()> {
    // Dirac: the rooms whose redaction targets this writes are withheld
    // before the write can suspend, and stay withheld if it fails.
    let targets = &context.state_changes.redaction_targets;
    state_store.redaction_targets.publish_changes(targets);
    let saved =
        state_store.save_changes_with_guard(state_store_guard, &context.state_changes).await;
    state_store.redaction_targets.changes_landed(targets, saved.is_ok()).await;
    saved?;

    if let Some(sync_token) = sync_token {
        *state_store.sync_token.write().await = Some(sync_token);
    }

    Ok(())
}

fn apply_changes(
    context: &Context,
    ignore_user_list_changes: &SharedObservable<Vec<OwnedUserId>>,
    previous_ignored_user_list: Option<Raw<IgnoredUserListEvent>>,
) {
    if let Some(event) =
        context.state_changes.account_data.get(&GlobalAccountDataEventType::IgnoredUserList)
    {
        match event.deserialize_as_unchecked::<IgnoredUserListEvent>() {
            Ok(event) => {
                let user_ids = event.content.ignored_users.into_keys().collect::<Vec<_>>();

                // Try to only trigger the observable if the ignored user list
                // has changed, from the previous time we've seen it. If we
                // couldn't load the previous event for any reason, always
                // trigger.
                if let Some(prev_user_ids) = previous_ignored_user_list
                    .and_then(|raw| raw.deserialize().ok())
                    .map(|event| event.content.ignored_users.into_keys().collect::<Vec<_>>())
                {
                    if user_ids != prev_user_ids {
                        ignore_user_list_changes.set(user_ids);
                    }
                } else {
                    ignore_user_list_changes.set(user_ids);
                }
            }

            Err(error) => {
                error!("Failed to deserialize ignored user list event: {error}")
            }
        }
    }
}

fn broadcast_room_info_notable_updates(
    context: &Context,
    state_store: &BaseStateStore,
    state_store_guard: &MutexGuard<'_, ()>,
) -> Result<()> {
    for (room_id, room_info) in &context.state_changes.room_infos {
        if let Some(room) = state_store.room(room_id) {
            let room_info_notable_update_reasons =
                context.room_info_notable_updates.get(room_id).copied().unwrap_or_default();
            room.update_room_info_with_store_guard(state_store_guard, |_| {
                (room_info.clone(), room_info_notable_update_reasons)
            })
            .map_err(StoreError::from)?;
        }
    }
    Ok(())
}

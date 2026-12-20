//! Feeds dialog: follow, refresh, and remove RSS and Atom feeds.

use super::*;
use flectar_mail_core::Core;
use flectar_mail_core::feeds::FeedInfo;
use slint::{ModelRc, SharedString, VecModel};
use std::sync::{Arc, Mutex};

struct State {
    core: Mutex<Option<Arc<Core>>>,
}

thread_local! {
    static STATE: State = const { State { core: Mutex::new(None) } };
}

pub(super) fn install(app: &AppWindow, runtime: &tokio::runtime::Handle) {
    let runtime = runtime.clone();
    let weak = app.as_weak();
    app.global::<FeedsUi>().on_add({
        let runtime = runtime.clone();
        let weak = weak.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let url = app.global::<FeedsUi>().get_address().to_string();
            run(&app, &runtime, async move |core| core.add_feed(url).await.map(|_| ()));
        }
    });
    app.global::<FeedsUi>().on_refresh({
        let runtime = runtime.clone();
        let weak = weak.clone();
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            run(&app, &runtime, async move |core| {
                core.refresh_feeds(Some(i64::from(id))).await
            });
        }
    });
    app.global::<FeedsUi>().on_refresh_all({
        let runtime = runtime.clone();
        let weak = weak.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            run(&app, &runtime, async move |core| core.refresh_feeds(None).await);
        }
    });
    app.global::<FeedsUi>().on_remove({
        let runtime = runtime.clone();
        let weak = weak.clone();
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            run(&app, &runtime, async move |core| core.remove_feed(i64::from(id)).await);
        }
    });
    app.global::<FeedsUi>().on_import_opml({
        let runtime = runtime.clone();
        let weak = weak.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let xml = app.global::<FeedsUi>().get_opml().to_string();
            run(&app, &runtime, async move |core| core.import_opml(xml).await.map(|_| ()));
        }
    });
    app.global::<FeedsUi>().on_choose_opml({
        let runtime = runtime.clone();
        let weak = weak.clone();
        move || {
            let weak = weak.clone();
            let runtime = runtime.clone();
            let _ = slint::spawn_local(async move {
                let Some(file) = rfd::AsyncFileDialog::new()
                    .set_title("Import OPML")
                    .add_filter("OPML", &["opml", "xml"])
                    .pick_file()
                    .await
                else {
                    return;
                };
                let Some(app) = weak.upgrade() else { return };
                let path = file.path().to_string_lossy().into_owned();
                app.global::<FeedsUi>().set_opml(path.clone().into());
                run(&app, &runtime, async move |core| {
                    core.import_opml(path).await.map(|_| ())
                });
            });
        }
    });
    app.global::<FeedsUi>().on_open_folder(move |folder_id| {
        let Some(app) = weak.upgrade() else { return };
        app.global::<FeedsUi>().set_open(false);
        app.invoke_select_scope(format!("Folder:{folder_id}").into());
    });
}

pub(super) fn core_ready(app: &AppWindow, runtime: &tokio::runtime::Handle, core: Arc<Core>) {
    STATE.with(|state| *state.core.lock().unwrap() = Some(core));
    reload(app, runtime);
}

fn core() -> Option<Arc<Core>> {
    STATE.with(|state| state.core.lock().unwrap().clone())
}

fn run<F, Fut>(app: &AppWindow, runtime: &tokio::runtime::Handle, work: F)
where
    F: FnOnce(Arc<Core>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = flectar_mail_core::error::Result<()>> + Send + 'static,
{
    let ui = app.global::<FeedsUi>();
    if ui.get_busy() {
        return;
    }
    let Some(core) = core() else {
        ui.set_error("Mail is not ready yet.".into());
        return;
    };
    ui.set_busy(true);
    ui.set_error(SharedString::new());
    let task = runtime.spawn(async move {
        let result = work(core.clone()).await;
        let feeds = core.list_feeds().await.unwrap_or_default();
        (result, feeds)
    });
    let weak = app.as_weak();
    let _ = slint::spawn_local(async move {
        let Some(app) = weak.upgrade() else { return };
        let ui = app.global::<FeedsUi>();
        ui.set_busy(false);
        match task.await {
            Ok((Ok(()), feeds)) => {
                ui.set_address(SharedString::new());
                ui.set_opml(SharedString::new());
                show(&app, feeds);
            }
            Ok((Err(error), feeds)) => {
                show(&app, feeds);
                ui.set_error(error.to_string().into());
            }
            Err(error) => ui.set_error(error.to_string().into()),
        }
    });
}

fn reload(app: &AppWindow, runtime: &tokio::runtime::Handle) {
    let Some(core) = core() else { return };
    let task = runtime.spawn(async move { core.list_feeds().await });
    let weak = app.as_weak();
    let _ = slint::spawn_local(async move {
        if let (Some(app), Ok(Ok(feeds))) = (weak.upgrade(), task.await) {
            show(&app, feeds);
        }
    });
}

fn show(app: &AppWindow, feeds: Vec<FeedInfo>) {
    let rows = feeds
        .into_iter()
        .map(|feed| FeedRow {
            id: i32::try_from(feed.id).unwrap_or(0),
            folder_id: i32::try_from(feed.folder_id).unwrap_or(0),
            title: feed.title.into(),
            url: feed.url.into(),
            unread: i32::try_from(feed.unread).unwrap_or(i32::MAX),
            error: feed.error.unwrap_or_default().into(),
        })
        .collect::<Vec<_>>();
    app.global::<FeedsUi>()
        .set_feeds(ModelRc::from(Rc::new(VecModel::from(rows))));
}

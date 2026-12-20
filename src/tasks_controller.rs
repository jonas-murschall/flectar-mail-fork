//! Local tasks in the calendar view.

use super::*;
use flectar_mail_core::Core;
use slint::{ModelRc, SharedString, VecModel};
use std::sync::{Arc, Mutex};

static CORE: Mutex<Option<Arc<Core>>> = Mutex::new(None);

pub(super) fn install(app: &AppWindow, runtime: &tokio::runtime::Handle) {
    let runtime = runtime.clone();
    app.global::<TasksUi>().on_add({
        let runtime = runtime.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let title = app.global::<TasksUi>().get_title().to_string();
            let due = app.global::<TasksUi>().get_due_date().to_string();
            run(&app, &runtime, async move |core| {
                core.add_task(title, String::new(), due).await.map(|_| ())
            });
        }
    });
    app.global::<TasksUi>().on_toggle({
        let runtime = runtime.clone();
        let weak = app.as_weak();
        move |id, done| {
            let Some(app) = weak.upgrade() else { return };
            run(&app, &runtime, async move |core| {
                core.set_task_done(i64::from(id), done).await
            });
        }
    });
    app.global::<TasksUi>().on_remove({
        let runtime = runtime.clone();
        let weak = app.as_weak();
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            run(&app, &runtime, async move |core| core.delete_task(i64::from(id)).await);
        }
    });
}

pub(super) fn core_ready(app: &AppWindow, runtime: &tokio::runtime::Handle, core: Arc<Core>) {
    *CORE.lock().unwrap() = Some(core);
    reload(app, runtime);
}

fn run<F, Fut>(app: &AppWindow, runtime: &tokio::runtime::Handle, work: F)
where
    F: FnOnce(Arc<Core>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = flectar_mail_core::error::Result<()>> + Send + 'static,
{
    let Some(core) = CORE.lock().unwrap().clone() else {
        app.global::<TasksUi>().set_error("Calendar is not ready yet.".into());
        return;
    };
    let task = runtime.spawn(async move {
        let result = work(core.clone()).await;
        let tasks = core.list_tasks().await.unwrap_or_default();
        (result, tasks)
    });
    let weak = app.as_weak();
    let _ = slint::spawn_local(async move {
        let Some(app) = weak.upgrade() else { return };
        match task.await {
            Ok((Ok(()), tasks)) => {
                app.global::<TasksUi>().set_title(SharedString::new());
                app.global::<TasksUi>().set_due_date(SharedString::new());
                app.global::<TasksUi>().set_error(SharedString::new());
                show(&app, tasks);
            }
            Ok((Err(error), tasks)) => {
                show(&app, tasks);
                app.global::<TasksUi>().set_error(error.to_string().into());
            }
            Err(error) => app.global::<TasksUi>().set_error(error.to_string().into()),
        }
    });
}

fn reload(app: &AppWindow, runtime: &tokio::runtime::Handle) {
    let Some(core) = CORE.lock().unwrap().clone() else { return };
    let task = runtime.spawn(async move { core.list_tasks().await });
    let weak = app.as_weak();
    let _ = slint::spawn_local(async move {
        if let (Some(app), Ok(Ok(tasks))) = (weak.upgrade(), task.await) {
            show(&app, tasks);
        }
    });
}

fn show(app: &AppWindow, tasks: Vec<flectar_mail_core::db::repo::tasks::Task>) {
    let rows = tasks
        .into_iter()
        .map(|task| TaskRow {
            id: i32::try_from(task.id).unwrap_or(0),
            title: task.title.into(),
            due_date: task.due_date.into(),
            done: task.done,
        })
        .collect::<Vec<_>>();
    app.global::<TasksUi>()
        .set_tasks(ModelRc::from(Rc::new(VecModel::from(rows))));
}

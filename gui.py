import tkinter as tk
from tkinter import ttk, messagebox, font as tkfont
import threading
import queue
import core
import os
import sys
import json
import datetime

# объявляем класс приложения
class SBOMGuardApp:
    # базовая конфигурация
    def __init__(self, root):
        self.root = root
        self.root.title("SBOM-Guard eBPF")
        self.root.geometry("1600x1000")
        
        default_font = tkfont.nametofont("TkDefaultFont")
        default_font.configure(size=16)
        text_font = tkfont.nametofont("TkTextFont")
        text_font.configure(size=16)
        fixed_font = tkfont.nametofont("TkFixedFont")
        fixed_font.configure(size=16)
        
        self.style = ttk.Style()
        self.style.theme_use('clam')
        self.style.configure('.', font=('Helvetica', 16))
        self.style.configure('Treeview', font=('Consolas', 15), rowheight=35, background="#2b2b2b", foreground="white", fieldbackground="#2b2b2b")
        self.style.configure('Treeview.Heading', font=('Helvetica', 15, 'bold'))
        self.style.configure('TButton', font=('Helvetica', 14, 'bold'), padding=5)
        self.style.configure('TLabelframe.Label', font=('Helvetica', 15, 'bold'))
        
        # возможность передачи событий из фоновых потоков в gui
        self.gui_queue = queue.Queue()
        self.monitors = {} 
        self.image_to_whitelist = {}
        self.tab_tables = {} 

        # объявляем панели
        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill='both', expand=True, padx=15, pady=15)

        self.dashboard_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.dashboard_frame, text="Панель администратора")
        self.setup_dashboard()

        self.settings_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.settings_frame, text="Настройки сканирования")
        self.setup_settings_tab()

        self.policy_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.policy_frame, text="Управление политиками")
        self.setup_policy_tab()

        # проверяем очередь чтобы определять новые события
        self.root.after(100, self.process_queue)

    # объявление панели администратора
    def setup_dashboard(self):
        # объявляем поля, кнопки и объекты
        top_frame = ttk.LabelFrame(self.dashboard_frame, text="Создание нового профиля")
        top_frame.pack(fill='x', padx=15, pady=10)

        ttk.Label(top_frame, text="Docker-образ:").pack(side='left', padx=10, pady=10)
        self.img_entry = ttk.Entry(top_frame, width=35)
        self.img_entry.pack(side='left', padx=10, pady=10)
        
        self.add_btn = ttk.Button(top_frame, text="Генерировать профиль", command=self.start_generation)
        self.add_btn.pack(side='left', padx=10, pady=10)

        self.status_var = tk.StringVar()
        self.status_var.set("")
        ttk.Label(top_frame, textvariable=self.status_var, foreground="blue").pack(side='left', padx=15)

        self.prevention_mode = tk.BooleanVar(value=False)
        mode_frame = ttk.LabelFrame(self.dashboard_frame, text="Режим защиты")
        mode_frame.pack(fill='x', padx=15, pady=5)
        
        chk = ttk.Checkbutton(mode_frame, text="БЛОКИРОВАНИЕ процессов", variable=self.prevention_mode)
        chk.pack(anchor='w', padx=10, pady=10)
        ttk.Label(mode_frame, text="* Если выключено — система работает в режиме логирования угроз.", foreground="gray").pack(anchor='w', padx=10, pady=(0, 10))

        log_frame = ttk.LabelFrame(self.dashboard_frame, text="ЖУРНАЛ ИНЦИДЕНТОВ")
        log_frame.pack(fill='both', expand=True, padx=15, pady=10)

        clear_btn = ttk.Button(log_frame, text="Очистить журнал", command=lambda: self.dash_tree.delete(*self.dash_tree.get_children()))
        clear_btn.pack(anchor='e', padx=5, pady=5)

        cols = ("time", "container", "file", "type", "pid", "reason", "action")
        self.dash_tree = ttk.Treeview(log_frame, columns=cols, show="headings", height=10)
        
        self.dash_tree.heading("time", text="Время")
        self.dash_tree.heading("container", text="Контейнер")
        self.dash_tree.heading("file", text="Путь к файлу")
        self.dash_tree.heading("type", text="Тип")
        self.dash_tree.heading("pid", text="PID")
        self.dash_tree.heading("reason", text="Причина нарушения")
        self.dash_tree.heading("action", text="Действие системы")
        
        self.dash_tree.column("time", width=120, anchor='center')
        self.dash_tree.column("container", width=150, anchor='center')
        self.dash_tree.column("file", width=350)
        self.dash_tree.column("type", width=120, anchor='center')
        self.dash_tree.column("pid", width=100, anchor='center')
        self.dash_tree.column("reason", width=250)
        self.dash_tree.column("action", width=250, anchor='center')

        self.dash_tree.tag_configure('alert', foreground='#ff4444', font=('Consolas', 15, 'bold'))
        self.dash_tree.tag_configure('block', foreground='#ff00ff', font=('Consolas', 15, 'bold'))
        
        scrollbar = ttk.Scrollbar(log_frame, orient="vertical", command=self.dash_tree.yview)
        self.dash_tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        self.dash_tree.pack(side='left', fill='both', expand=True, padx=5, pady=5)

    # объявление панели настроек
    def setup_settings_tab(self):
        self.cfg_elf = tk.BooleanVar(value=True)
        self.cfg_libs = tk.BooleanVar(value=True)
        self.cfg_shell = tk.BooleanVar(value=True)
        self.cfg_python = tk.BooleanVar(value=True)
        self.cfg_text_app = tk.BooleanVar(value=True)
        self.cfg_symlinks = tk.BooleanVar(value=True)

        # редактирование типов файлов
        set_frame = ttk.LabelFrame(self.settings_frame, text="Типы файлов для добавления в белый список")
        set_frame.pack(fill='x', padx=20, pady=10, ipadx=10, ipady=10)

        ttk.Checkbutton(set_frame, text="Исполняемые Linux-бинарники (ELF, PIE)", variable=self.cfg_elf).pack(anchor='w', pady=5)
        ttk.Checkbutton(set_frame, text="Разделяемые библиотеки (.so, shared libs)", variable=self.cfg_libs).pack(anchor='w', pady=5)
        ttk.Checkbutton(set_frame, text="Shell-скрипты (sh, bash)", variable=self.cfg_shell).pack(anchor='w', pady=5)
        ttk.Checkbutton(set_frame, text="Python-скрипты (.py)", variable=self.cfg_python).pack(anchor='w', pady=5)
        ttk.Checkbutton(set_frame, text="Текстовые скрипты", variable=self.cfg_text_app).pack(anchor='w', pady=5)
        ttk.Checkbutton(set_frame, text="Символические ссылки (Symlinks)", variable=self.cfg_symlinks).pack(anchor='w', pady=15)

        # редактирование папок для анализа
        dirs_frame = ttk.LabelFrame(self.settings_frame, text="Директории для сканирования")
        dirs_frame.pack(fill='both', expand=True, padx=20, pady=10, ipadx=10, ipady=10)

        self.dir_listbox = tk.Listbox(dirs_frame, font=('Consolas', 15), selectmode=tk.SINGLE)
        self.dir_listbox.pack(side='left', fill='both', expand=True, padx=(10, 5), pady=10)
        
        for d in['/bin', '/usr/bin', '/usr/sbin', '/usr/local/bin', '/app']:
            self.dir_listbox.insert(tk.END, d)
            
        scrollbar = ttk.Scrollbar(dirs_frame, orient="vertical", command=self.dir_listbox.yview)
        self.dir_listbox.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='left', fill='y', pady=10)

        ctrl_frame = ttk.Frame(dirs_frame)
        ctrl_frame.pack(side='right', fill='y', padx=15, pady=10)

        ttk.Label(ctrl_frame, text="Новая директория:").pack(anchor='w', pady=(0, 5))
        self.new_dir_entry = ttk.Entry(ctrl_frame, width=30)
        self.new_dir_entry.pack(pady=(0, 15))

        ttk.Button(ctrl_frame, text="Добавить", command=self.add_scan_dir).pack(fill='x', pady=5)
        ttk.Button(ctrl_frame, text="Удалить выбранную", command=self.remove_scan_dir).pack(fill='x', pady=5)
        
        ttk.Label(self.settings_frame, text="* Изменение настроек повлияет только на новые профили.", foreground="gray").pack(anchor='w', padx=20, pady=10)

    # добавить новую директорию в список
    def add_scan_dir(self):
        new_dir = self.new_dir_entry.get().strip()
        if not new_dir:
            return messagebox.showwarning("Внимание", "Укажите путь к директории!")
        if not new_dir.startswith('/'):
            new_dir = '/' + new_dir
        existing = self.dir_listbox.get(0, tk.END)
        if new_dir in existing:
            return messagebox.showinfo("Информация", "Эта директория уже есть в списке.")
        self.dir_listbox.insert(tk.END, new_dir)
        self.new_dir_entry.delete(0, tk.END)

    # удалить выбранную директорию из списка
    def remove_scan_dir(self):
        selected = self.dir_listbox.curselection()
        if not selected:
            return messagebox.showwarning("Внимание", "Выберите директорию для удаления!")
        self.dir_listbox.delete(selected[0])

    # объявляем вкладку ручного редактирвоания профилей
    def setup_policy_tab(self):
        # выбрать образ для которого изменения применять
        sel_frame = ttk.Frame(self.policy_frame)
        sel_frame.pack(fill='x', padx=15, pady=15)
        ttk.Label(sel_frame, text="Выберите образ:").pack(side='left', padx=10)
        self.policy_combo = ttk.Combobox(sel_frame, state="readonly", width=40)
        self.policy_combo.pack(side='left', padx=10)

        add_frame = ttk.LabelFrame(self.policy_frame, text="➕ Добавить файл в Белый список")
        add_frame.pack(fill='x', padx=15, pady=10)
        
        ttk.Label(add_frame, text="Путь в контейнере:").grid(row=0, column=0, padx=10, pady=10, sticky='e')
        self.add_path_entry = ttk.Entry(add_frame, width=50)
        self.add_path_entry.grid(row=0, column=1, padx=10, pady=10, sticky='w')

        ttk.Label(add_frame, text="Источник хеша:").grid(row=1, column=0, padx=10, pady=10, sticky='e')
        self.hash_mode = tk.StringVar(value="hash")
        rb_frame = ttk.Frame(add_frame)
        rb_frame.grid(row=1, column=1, sticky='w')
        ttk.Radiobutton(rb_frame, text="Ввести хеш", variable=self.hash_mode, value="hash").pack(side='left', padx=10)
        ttk.Radiobutton(rb_frame, text="Вычислить из файла ОС", variable=self.hash_mode, value="file").pack(side='left', padx=10)

        ttk.Label(add_frame, text="Значение:").grid(row=2, column=0, padx=10, pady=10, sticky='e')
        self.add_val_entry = ttk.Entry(add_frame, width=50)
        self.add_val_entry.grid(row=2, column=1, padx=10, pady=10, sticky='w')
        
        ttk.Button(add_frame, text="Добавить", command=self.do_add_file).grid(row=3, column=1, pady=15, sticky='w')

        rm_frame = ttk.LabelFrame(self.policy_frame, text="➖ Удалить файл из Белого списка")
        rm_frame.pack(fill='x', padx=15, pady=20)
        ttk.Label(rm_frame, text="Путь в контейнере:").grid(row=0, column=0, padx=10, pady=15, sticky='e')
        self.rm_path_entry = ttk.Entry(rm_frame, width=40)
        self.rm_path_entry.grid(row=0, column=1, padx=10, pady=15, sticky='w')
        ttk.Button(rm_frame, text="Удалить файл", command=self.do_remove_file).grid(row=0, column=2, padx=15, pady=15)

    # начать генерацию профиля в отдельном потоке
    def start_generation(self):
        image_name = self.img_entry.get().strip()
        if not image_name: return messagebox.showerror("Ошибка", "Введите имя образа!")
            
        scan_dirs = list(self.dir_listbox.get(0, tk.END))
        if not scan_dirs:
            return messagebox.showerror("Ошибка", "Список директорий для сканирования пуст!")
        
        # собираем конфигурацию для сканирования
        scan_config = {
            'elf': self.cfg_elf.get(), 'libs': self.cfg_libs.get(),
            'shell': self.cfg_shell.get(), 'python': self.cfg_python.get(),
            'text_app': self.cfg_text_app.get(), 'symlinks': self.cfg_symlinks.get(),
            'dirs': scan_dirs
        }
        
        self.add_btn.config(state='disabled')
        # генерация запускается в отдельном потоке
        threading.Thread(target=self._generate_thread, args=(image_name, scan_config), daemon=True).start()

    # фоновая задача для target=self._generate_thread
    def _generate_thread(self, image_name, scan_config):
        def update_progress(msg): self.gui_queue.put(('status', msg))
        try:
            whitelist_file = core.generate_profile(image_name, update_progress, scan_config)
            self.gui_queue.put(('create_tab', image_name, whitelist_file))
        except Exception as e:
            self.gui_queue.put(('status', f"Ошибка: {str(e)}"))
        finally:
            self.gui_queue.put(('enable_btn',))

    # объявляем отдельное окно для контейнера
    def create_container_tab(self, image_name, whitelist_file):
        # журнал мониторинга, запуск и остановка
        self.image_to_whitelist[image_name] = whitelist_file
        self.policy_combo['values'] = list(self.image_to_whitelist.keys())
        if not self.policy_combo.get(): self.policy_combo.current(0)

        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text=f"{image_name}")
        self.notebook.select(tab)

        stop_event = threading.Event()
        auto_cid = core.get_container_id_by_image(image_name)

        ctrl_frame = ttk.Frame(tab)
        ctrl_frame.pack(fill='x', padx=15, pady=10)
        
        ttk.Label(ctrl_frame, text="Container ID:").pack(side='left')
        id_entry = ttk.Entry(ctrl_frame, width=25)
        id_entry.pack(side='left', padx=10)
        
        if auto_cid:
            id_entry.insert(0, auto_cid)

        # запуск остановка мониторинга
        def toggle_monitor():
            cid = id_entry.get().strip()
            if not cid: return messagebox.showwarning("Внимание", "Укажите ID контейнера!")
            if btn['text'] == "▶ Запустить мониторинг":
                btn.config(text="⏹ Остановить")
                id_entry.config(state='disabled')
                stop_event.clear()
                
                def log_callback(event_data):
                    # передаем собития в основную нить через очередь.
                    self.gui_queue.put(('log', cid, log_tree, event_data))
                
                # запускаем отдельный поток для мониторинга
                is_prevention_enabled_cb = lambda: self.prevention_mode.get()
                t = threading.Thread(target=core.start_monitor, 
                                     args=(cid, whitelist_file, log_callback, stop_event, is_prevention_enabled_cb), 
                                     daemon=True)
                t.start()
                self.monitors[cid] = stop_event
            else:
                btn.config(text="▶ Запустить мониторинг")
                id_entry.config(state='normal')
                # устанавливаем stop_event для завершения мониторинга
                stop_event.set()

        # объявляем журнал с логами событий
        btn = ttk.Button(ctrl_frame, text="▶ Запустить мониторинг", command=toggle_monitor)
        btn.pack(side='left', padx=15)

        clear_btn = ttk.Button(ctrl_frame, text="Очистить журнал", command=lambda: log_tree.delete(*log_tree.get_children()))
        clear_btn.pack(side='left', padx=15)

        close_btn = ttk.Button(ctrl_frame, text="❌ Закрыть вкладку", command=lambda: self.close_container_tab(image_name, tab, stop_event))
        close_btn.pack(side='right', padx=15)

        paned = ttk.PanedWindow(tab, orient=tk.VERTICAL)
        paned.pack(fill='both', expand=True, padx=15, pady=10)

        log_frame = ttk.LabelFrame(paned, text="Журнал инцидентов")
        
        log_cols = ("time", "status", "path", "type", "pid", "reason", "action")
        log_tree = ttk.Treeview(log_frame, columns=log_cols, show="headings", height=8)
        
        log_tree.heading("time", text="Время")
        log_tree.heading("status", text="Статус")
        log_tree.heading("path", text="Путь к файлу")
        log_tree.heading("type", text="Тип")
        log_tree.heading("pid", text="PID")
        log_tree.heading("reason", text="Причина")
        log_tree.heading("action", text="Действие")
        
        log_tree.column("time", width=120, anchor='center')
        log_tree.column("status", width=100, anchor='center')
        log_tree.column("path", width=350)
        log_tree.column("type", width=120, anchor='center')
        log_tree.column("pid", width=100, anchor='center')
        log_tree.column("reason", width=250)
        log_tree.column("action", width=200, anchor='center')

        log_tree.tag_configure('ok', foreground='#00ff00')
        log_tree.tag_configure('alert', foreground='#ff4444', font=('Consolas', 15, 'bold'))
        log_tree.tag_configure('block', foreground='#ff00ff', font=('Consolas', 15, 'bold'))
        log_tree.tag_configure('info', foreground='#aaaaaa')
        log_tree.tag_configure('error', foreground='yellow')

        scrollbar_log = ttk.Scrollbar(log_frame, orient="vertical", command=log_tree.yview)
        log_tree.configure(yscrollcommand=scrollbar_log.set)
        scrollbar_log.pack(side='right', fill='y')
        log_tree.pack(side='left', fill='both', expand=True, padx=5, pady=5)
        
        paned.add(log_frame, weight=1)

        list_frame = ttk.LabelFrame(paned, text="Белый список")
        tree_frame = ttk.Frame(list_frame)
        tree_frame.pack(side='left', fill='both', expand=True, padx=5, pady=5)
        
        side_frame = ttk.Frame(list_frame)
        side_frame.pack(side='right', fill='y', padx=15, pady=15)

        columns = ("path", "hash", "type")
        tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=8)
        tree.heading("path", text="Путь")
        tree.heading("hash", text="SHA-256 хеш")
        tree.heading("type", text="Тип")
        tree.column("path", width=450)
        tree.column("hash", width=350)
        tree.column("type", width=150)
        
        scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        tree.pack(side='left', fill='both', expand=True)
        paned.add(list_frame, weight=2)

        # делаем поиск по файлам
        count_var = tk.StringVar(value="Всего: 0")
        ttk.Label(side_frame, textvariable=count_var, font=('Helvetica', 16, 'bold')).pack(anchor='w', pady=(0, 20))

        ttk.Label(side_frame, text="Поиск по пути:").pack(anchor='w')
        search_var = tk.StringVar()
        search_entry = ttk.Entry(side_frame, textvariable=search_var, width=25)
        search_entry.pack(anchor='w', pady=(5, 30))

        del_btn = ttk.Button(side_frame, text="Удалить выбранный\nфайл из списка", command=lambda: self.delete_selected_from_table(image_name))
        del_btn.pack(fill='x', pady=5)

        self.tab_tables[image_name] = (tree, count_var, search_var)
        search_entry.bind("<KeyRelease>", lambda e: self.refresh_table(image_name))
        
        self.refresh_table(image_name)

    # при закрытии вкладки контейнера останавливаем мониторинг
    def close_container_tab(self, image_name, tab_widget, stop_event):
        if messagebox.askyesno("Подтверждение", f"Закрыть вкладку '{image_name}'?\nФайлы политик сохранятся на диске."):
            stop_event.set()
            self.notebook.forget(tab_widget)
            if image_name in self.image_to_whitelist: del self.image_to_whitelist[image_name]
            if image_name in self.tab_tables: del self.tab_tables[image_name]
            self.policy_combo['values'] = list(self.image_to_whitelist.keys())
            if self.policy_combo.get() == image_name:
                self.policy_combo.set('')
                if self.policy_combo['values']: self.policy_combo.current(0)

    # обновляем отображение булого списка на вкладке контейнера
    def refresh_table(self, image_name):
        if image_name not in self.tab_tables: return
        tree, count_var, search_var = self.tab_tables[image_name]
        wl_file = self.image_to_whitelist.get(image_name)
        if not wl_file or not os.path.exists(wl_file): return
        
        search_query = search_var.get().lower()

        for item in tree.get_children(): tree.delete(item)
            
        total_count = 0
        visible_count = 0
        
        try:
            with open(wl_file, 'r') as f: 
                data = json.load(f)
            
            total_count = len(data)
            
            # добавленные вручную записи отображаются вверху списка
            def get_sort_key(item):
                path, info = item
                is_manual = False
                if isinstance(info, dict):
                    is_manual = (info.get('type') == 'Добавлен вручную')
                return (not is_manual, path)

            # перечитываем белый список для поиск изменений
            for path, info in sorted(data.items(), key=get_sort_key):
                if search_query in path.lower():
                    if isinstance(info, dict):
                        h = str(info.get('hash') or 'ОШИБКА ХЕША')
                        t = str(info.get('type') or 'Неизвестно')
                    else:
                        h = str(info)
                        t = 'Legacy'
                        
                    display_hash = h[:25] + '...' if len(h) > 25 else h
                    tree.insert("", "end", values=(path, display_hash, t))
                    visible_count += 1
        except Exception as e:
            print(f"Ошибка загрузки таблицы: {e}")

        if search_query: count_var.set(f"Всего: {total_count}\nНайдено: {visible_count}")
        else: count_var.set(f"Всего: {total_count}")

    # добавляем новый путь в профиль
    def do_add_file(self):
        img = self.policy_combo.get()
        if not img: return messagebox.showerror("Ошибка", "Выберите образ!")
        path = self.add_path_entry.get().strip()
        val = self.add_val_entry.get().strip()
        if not path or not val: return messagebox.showerror("Ошибка", "Заполните все поля!")

        wl_file = self.image_to_whitelist[img]
        local_src = val if self.hash_mode.get() == "file" else None
        prov_hash = val if self.hash_mode.get() == "hash" else None

        try:
            core.add_file_to_whitelist(path, local_src, prov_hash, wl_file)
            messagebox.showinfo("Успех", f"Файл {path} добавлен!")
            self.refresh_table(img)
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    # удаляем выбранный путь из профиля
    def do_remove_file(self):
        img = self.policy_combo.get()
        path = self.rm_path_entry.get().strip()
        if not img or not path: return messagebox.showerror("Ошибка", "Выберите образ и укажите путь!")
        
        wl_file = self.image_to_whitelist[img]
        try:
            if core.remove_file_from_whitelist(path, wl_file):
                messagebox.showinfo("Успех", f"Файл {path} удален!")
                self.refresh_table(img)
            else:
                messagebox.showwarning("Внимание", "Файл не найден в списке.")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    # удаляем выбранную запись из таблицы из профиля
    def delete_selected_from_table(self, image_name):
        tree = self.tab_tables[image_name][0]
        selected = tree.selection()
        if not selected: return
        path_to_remove = tree.item(selected[0])['values'][0]
        wl_file = self.image_to_whitelist[image_name]
        
        if messagebox.askyesno("Подтверждение", f"Удалить {path_to_remove} из белого списка?"):
            if core.remove_file_from_whitelist(path_to_remove, wl_file):
                self.refresh_table(image_name)

    # обрабатываем сообщения из всех потоков
    def process_queue(self):
        try:
            while True:
                msg = self.gui_queue.get_nowait()
                msg_type = msg[0]

                # проверяем тип сообщения

                if msg_type == 'status':
                    self.status_var.set(msg[1])
                elif msg_type == 'enable_btn':
                    self.add_btn.config(state='normal')
                elif msg_type == 'create_tab':
                    self.create_container_tab(msg[1], msg[2])
                elif msg_type == 'log':
                    cid, log_tree, event_data = msg[1], msg[2], msg[3]
                    level = event_data.get('level', 'INFO')
                    now = datetime.datetime.now().strftime("%H:%M:%S")

                    if 'msg' in event_data:
                        log_tree.insert("", 0, values=(now, f"[{level}]", event_data['msg'], "", "", "", ""), tags=(level.lower(),))
                    else:
                        # логируем
                        path = event_data['path']
                        reason = event_data['reason']
                        action = event_data['action']
                        file_type = event_data['type']
                        pid = event_data['pid']
                        
                        log_tree.insert("", 0, values=(now, f"[{level}]", path, file_type, pid, reason, action), tags=(level.lower(),))

                        # в панель администратора выносится только важное
                    if level in['ALERT', 'BLOCK']:
                            self.dash_tree.insert("", 0, values=(now, cid[:8], path, file_type, pid, reason, action), tags=(level.lower(),))
        except queue.Empty:
            pass
        
        # проверяем очередь на новые события
        self.root.after(100, self.process_queue)

if __name__ == "__main__":
    # необходимы повышенные права
    if os.geteuid() != 0:
        print("\033[91mОШИБКА: GUI должен быть запущен с правами sudo!\033[0m")
        sys.exit(1)

    root = tk.Tk()
    app = SBOMGuardApp(root)
    root.mainloop()

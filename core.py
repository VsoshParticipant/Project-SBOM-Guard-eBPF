import subprocess
import json
import os
import hashlib
import magic
import shutil
import time
import signal
from pathlib import Path

# типы файлов, которые будет анализировать приложение
EXECUTABLE_MIMES =[
    'application/x-executable',
    'application/x-pie-executable', 
    'application/x-sharedlib',
    'text/x-shellscript',
    'text/x-script.python',
    'text/x-python'
]

# запуск внешней команды в терминале системы
def run_command(cmd):
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result

# вычисление SHA-256 для файла, через поблочное чтение по 4096 байта
def get_sha256(file_path):
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except (FileNotFoundError, PermissionError, IsADirectoryError, OSError):
        return None

# берем ID первого запещенного контейнера по его имени
def get_container_id_by_image(image_name):
    cmd = f"docker ps -q --filter ancestor={image_name} | head -n 1"
    res = run_command(cmd)
    if res and res.stdout and res.stdout.strip():
        return res.stdout.strip()
    return ""

# получить PID контейнера на хостовой машине
# чтобы можно было обращаться вот так: /proc/<PID>/file
def get_container_pid(container_id):
    cmd = f"docker inspect --format '{{{{.State.Pid}}}}' {container_id}"
    res = run_command(cmd)
    if res and res.stdout and res.stdout.strip().isdigit():
        return res.stdout.strip()
    return None

# формируем профиль безопасности для Docker-образа
def generate_profile(image_name, progress_cb, scan_config):
    safe_name = image_name.replace(':', '_').replace('/', '_')
    sbom_file = f'sbom_{safe_name}.json'
    whitelist_file = f'whitelist_{safe_name}.json'
    temp_rootfs = f'/tmp/rootfs_{safe_name}'

    progress_cb(f"1. Генерация SBOM для {image_name}")
    if shutil.which('syft') is None:
        raise Exception("Утилита syft не найдена!")
    # анализируем состав ПО
    run_command(f"syft {image_name} -o cyclonedx-json > {sbom_file}")

    progress_cb("2. Экспорт файловой системы")
    # создаем временный контейнер
    cid_cmd = subprocess.run(['docker', 'create', image_name], capture_output=True, text=True)
    container_id = cid_cmd.stdout.strip()
    if not container_id:
        raise Exception("Не удалось создать временный контейнер.")

    # экспортируем файловую систему контейнера
    run_command(f"docker export {container_id} -o rootfs_{safe_name}.tar")
    run_command(f"docker rm {container_id}")

    # удаляем устаревшие файлы
    if os.path.exists(temp_rootfs):
        run_command(f"rm -rf {temp_rootfs}")
    os.makedirs(temp_rootfs, exist_ok=True)
    
    # разархивируем файловую систему
    progress_cb("3. Распаковка архива")
    run_command(f"tar -xf rootfs_{safe_name}.tar -C {temp_rootfs} 2>/dev/null")
    if os.path.exists(f'rootfs_{safe_name}.tar'):
        os.remove(f'rootfs_{safe_name}.tar')

    # начинаем поиск исполняемых файлов
    progress_cb("4. Анализ файлов и хеширование")
    m = magic.Magic(mime=True)
    whitelist = {}
    
    # набор каталогов для анализа
    scan_dirs = scan_config.get('dirs',['/bin', '/usr/bin', '/usr/sbin', '/usr/local/bin', '/app'])
    
    for dir_path in scan_dirs:
        search_path = dir_path.lstrip('/')
        full_dir = Path(temp_rootfs) / search_path
        if not full_dir.exists():
            continue
            
        # рекурсивно обходим выбранную директорию и анализируем все файлы
        for root, _, files in os.walk(full_dir):
            for file in files:
                full_path = Path(root) / file
                rel_path = '/' + str(full_path.relative_to(temp_rootfs))
                
                target_path = full_path
                is_symlink = False
                
                # если символическая ссылка хеш считаем для конечного файла
                if full_path.is_symlink():
                    if not scan_config.get('symlinks', True):
                        continue
                    is_symlink = True
                    try:
                        resolved = full_path.resolve()
                        if str(resolved).startswith(temp_rootfs):
                            target_path = resolved
                        else:
                            continue
                    except:
                        continue

                # проверка на существования путей
                if not target_path.exists() or target_path.is_dir():
                    continue

                # определяем тип файла по его сигнатурам
                try:
                    file_type = m.from_file(str(target_path))
                except:
                    continue

                # проверка входит ли найденный объект в набор типов для анализа
                is_valid = False
                if scan_config.get('elf', True) and any(mime in file_type for mime in['application/x-executable', 'application/x-pie-executable']):
                    is_valid = True
                elif scan_config.get('libs', True) and 'application/x-sharedlib' in file_type:
                    is_valid = True
                elif scan_config.get('shell', True) and 'text/x-shellscript' in file_type:
                    is_valid = True
                elif scan_config.get('python', True) and any(mime in file_type for mime in['text/x-script.python', 'text/x-python']):
                    is_valid = True
                elif scan_config.get('text_app', True) and 'text/plain' in file_type:
                    is_valid = True

                # сохраняем в белый список: {путь : (хеш и тип)}
                if is_valid:
                    file_hash = get_sha256(target_path)
                    if file_hash:
                        pretty_type = "Скрипт" if "text" in file_type else "Бинарный"
                        if is_symlink:
                            pretty_type = "Симлинк"
                        whitelist[rel_path] = {'hash': file_hash, 'type': pretty_type}

    # сохраняем полученный профиль
    with open(whitelist_file, 'w') as f:
        json.dump(whitelist, f, indent=2)
        
    # удаляем выгруженную файловую систему
    run_command(f"rm -rf {temp_rootfs}")
    progress_cb(f"Добавлено {len(whitelist)} объектов в профиль.")
    return whitelist_file

# ручное добавление файла в профиль
def add_file_to_whitelist(target_path, local_source, provided_hash, whitelist_file):
    if not os.path.exists(whitelist_file):
        raise Exception(f"Файл списка {whitelist_file} не найден!")
        
    with open(whitelist_file, 'r') as f:
        whitelist = json.load(f)

    # вычисляем хеш файла
    final_hash = provided_hash
    if not final_hash and local_source:
        if not os.path.exists(local_source):
            raise Exception(f"Локальный файл {local_source} не найден.")
        final_hash = get_sha256(local_source)
        
    if not final_hash:
        raise Exception("Не удалось получить хеш файла.")

    if not target_path.startswith('/'):
        target_path = '/' + target_path

    # добавляем файл в профиль
    whitelist[target_path] = {'hash': final_hash, 'type': 'Добавлен вручную'}

    with open(whitelist_file, 'w') as f:
        json.dump(whitelist, f, indent=2)
    return final_hash

# удаляем файл из профиля
def remove_file_from_whitelist(target_path, whitelist_file):
    # возвращает True, если запись существовала и была удалена
    if not os.path.exists(whitelist_file):
        raise Exception(f"Файл списка {whitelist_file} не найден!")
        
    with open(whitelist_file, 'r') as f:
        whitelist = json.load(f)

    if not target_path.startswith('/'):
        target_path = '/' + target_path

    if target_path in whitelist:
        del whitelist[target_path]
        with open(whitelist_file, 'w') as f:
            json.dump(whitelist, f, indent=2)
        return True
    return False

# запускаем мониторинг контейнера
def start_monitor(container_id, whitelist_file, log_cb, stop_event, is_prevention_enabled_cb):
    host_pid = get_container_pid(container_id)
    if not host_pid:
        log_cb({'level': 'ERROR', 'msg': f"Не удалось получить PID для {container_id[:8]}. Контейнер запущен?"})
        return

    log_cb({'level': 'INFO', 'msg': f"Мониторинг запущен. (PID: {host_pid})"})
    tracee_name = f"tracee_{container_id[:8]}"

    # удаляем возможный старый контейнер Tracee
    run_command(f"docker rm -f {tracee_name}")

    # запускаем Tracee в привилегированном контейнере и фильтруется только execve-события
    tracee_cmd = (
        f"docker run --name {tracee_name} --rm --privileged "
        f"--pid=host --cgroupns=host --uts=host "
        f"-v /sys/kernel/debug:/sys/kernel/debug "
        f"-v /var/run/docker.sock:/var/run/docker.sock "
        f"-v /etc/os-release:/etc/os-release-host:ro "
        f"aquasec/tracee:latest --output json "
        f"--scope container={container_id} --events execve"
    )

    # запускаем монитоинг
    proc = subprocess.Popen(tracee_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    # stop_event позволяет безопасно остановить поток мониторинга из gui
    try:
        while not stop_event.is_set():
            line = proc.stdout.readline()
            if not line:
                time.sleep(0.1)
                continue
                
            try:
                event = json.loads(line.strip())
                if event.get('eventName') == 'execve':
                    args = event.get('args',[])
                    path = next((arg['value'] for arg in args if arg['name'] == 'pathname'), None)
                    target_host_pid = event.get('hostProcessId')
                    
                    if path:
                        # профиль читается перед каждой проверкой, чтобы применялись ручные изменения
                        with open(whitelist_file, 'r') as f:
                            current_whitelist = json.load(f)
                            
                        violation = False
                        reason = "-"
                        action = "Разрешено"
                        file_type = "Неизвестно"
                        level = "OK"

                        # фильтрация по пути.
                        if path not in current_whitelist:
                            violation = True
                            reason = "Путь не найден"
                            level = "ALERT"
                            action = "Уведомление"
                        else:
                            # проверка по текущему хешу файла
                            file_type = current_whitelist[path].get('type', 'Неизвестно')
                            host_file_path = f"/proc/{host_pid}/root{path}"
                            current_hash = get_sha256(host_file_path)
                            expected_hash = current_whitelist[path]['hash']
                            
                            if current_hash is None:
                                log_cb({'level': 'WARN', 'msg': f"Файл недоступен для хеширования: {path}"})
                                continue
                            elif current_hash != expected_hash:
                                violation = True
                                reason = "Хеш не совпадает"
                                level = "ALERT"
                                action = "Уведомление"

                        if violation:
                            if is_prevention_enabled_cb() and target_host_pid:
                                try:
                                    # принудительно блокируем процесс
                                    os.kill(int(target_host_pid), signal.SIGKILL)
                                    level = "BLOCK"
                                    action = "ЗАБЛОКИРОВАН"
                                except Exception:
                                    action = "Процесс завершился"
                        
                        # создаем лог в журнал    
                        log_cb({
                            'level': level,
                            'path': path,
                            'type': file_type,
                            'pid': target_host_pid or "-",
                            'reason': reason,
                            'action': action
                        })
            except json.JSONDecodeError:
                continue
    finally:
        # при остановке мониторинга завершаем Tracee
        # удаляем вспомогательный контейнер
        proc.terminate()
        run_command(f"docker rm -f {tracee_name}")
        log_cb({'level': 'INFO', 'msg': "Мониторинг безопасно остановлен."})

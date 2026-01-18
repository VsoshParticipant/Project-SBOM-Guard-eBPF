#!/usr/bin/env python3
import argparse
import subprocess
import json
import os
import hashlib
import magic
import sys
import shutil
from pathlib import Path

SCAN_DIRS = ['/bin', '/usr/bin', '/usr/sbin', '/usr/local/bin', '/app']
TEMP_ROOTFS = '/tmp/sbom_guard_rootfs'

EXECUTABLE_MIMES = [
    'application/x-executable',
    'application/x-sharedlib',
    'application/x-pie-executable',
    'text/x-shellscript',
    'text/x-script.python',
    'text/x-python'
]


def run_command(cmd, capture=False):
    result = subprocess.run(cmd, shell=True, capture_output=capture, text=True)
    if result.returncode != 0:
        return None
    return result.stdout if capture else result

def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except (FileNotFoundError, PermissionError, IsADirectoryError, OSError):
        return None


def generate_sbom(image_name, output_file='sbom.json'):
    print(f"Генерация SBOM для {image_name}...")
    if shutil.which('syft') is None:
        print("ОШИБКА: Утилита syft не найдена.")
        sys.exit(1)
        
    run_command(f"syft {image_name} -o cyclonedx-json > {output_file}")
    if os.path.exists(output_file) and os.path.getsize(output_file) > 0:
        print(f"SBOM сохранён в {output_file}")
    else:
        print("ОШИБКА: Не удалось сгенерировать SBOM.")
        sys.exit(1)

def extract_rootfs(image_name):
    print("Создание временного контейнера и экспорт rootfs...")
    container_id_cmd = subprocess.run(['docker', 'create', image_name], capture_output=True, text=True)
    container_id = container_id_cmd.stdout.strip()
    
    if not container_id:
        print("ОШИБКА: не удалось создать временный контейнер.")
        sys.exit(1)

    run_command(f"docker export {container_id} -o rootfs.tar")
    run_command(f"docker rm {container_id}", capture=True)

    if os.path.exists(TEMP_ROOTFS):
        run_command(f"rm -rf {TEMP_ROOTFS}")
    os.makedirs(TEMP_ROOTFS, exist_ok=True)
    
    print(f"Распаковка архива в {TEMP_ROOTFS}...")
    run_command(f"tar -xf rootfs.tar -C {TEMP_ROOTFS} 2>/dev/null")
    
    if os.path.exists('rootfs.tar'):
        os.remove('rootfs.tar')
        
    if not os.listdir(TEMP_ROOTFS):
        print("ОШИБКА: Папка rootfs пуста после распаковки!")
        sys.exit(1)
        
    print(f"Rootfs успешно распакован.")

def cleanup_rootfs():
    run_command(f"rm -rf {TEMP_ROOTFS}")

def generate_whitelist(image_name, sbom_file='sbom.json', whitelist_file='whitelist.json'):
    print(f"Запуск анализа для образа: {image_name}")
    
    if not os.path.exists(sbom_file) or os.path.getsize(sbom_file) == 0:
        generate_sbom(image_name, sbom_file)
    
    extract_rootfs(image_name)

    try:
        m = magic.Magic(mime=True)
    except:
        print("ОШИБКА python-magic. Убедитесь, что libmagic установлен.")
        sys.exit(1)

    whitelist = {}
    
    for dir_path in SCAN_DIRS:
        search_path = dir_path.lstrip('/')
        full_dir = Path(TEMP_ROOTFS) / search_path
        
        if not full_dir.exists():
            continue
            
        for root, _, files in os.walk(full_dir):
            for file in files:
                full_path = Path(root) / file
                rel_path = '/' + str(full_path.relative_to(TEMP_ROOTFS))
                
                target_path = full_path
                is_symlink = False
                
                if full_path.is_symlink():
                    is_symlink = True
                    try:
                        resolved = full_path.resolve()
                        if str(resolved).startswith(TEMP_ROOTFS):
                            target_path = resolved
                        else:
                            continue 
                    except:
                        continue

                if not target_path.exists() or target_path.is_dir():
                    continue

                try:
                    file_type = m.from_file(str(target_path))
                except:
                    continue

                is_valid = False
                if any(mime in file_type for mime in EXECUTABLE_MIMES):
                    is_valid = True
                elif 'text/plain' in file_type and ('/app/' in rel_path or '/bin/' in rel_path):
                    is_valid = True

                if is_valid:
                    file_hash = calculate_sha256(target_path)
                    
                    if file_hash:
                        whitelist[rel_path] = {
                            'hash': file_hash, 
                            'type': 'symlink' if is_symlink else 'binary',
                            'mime': file_type
                        }

    with open(whitelist_file, 'w') as f:
        json.dump(whitelist, f, indent=2)
        
    print(f"Готово! Whitelist ({len(whitelist)} объектов) сохранён в {whitelist_file}")
    cleanup_rootfs()


def add_file_to_whitelist(target_path, local_source=None, provided_hash=None, whitelist_file='whitelist.json'):
    if not os.path.exists(whitelist_file):
        print(f"Файл {whitelist_file} не найден. Создаю новый.")
        whitelist = {}
    else:
        with open(whitelist_file, 'r') as f:
            whitelist = json.load(f)

    final_hash = None
    if provided_hash:
        final_hash = provided_hash
    elif local_source:
        if not os.path.exists(local_source):
            print(f"ОШИБКА: Локальный файл {local_source} не найден.")
            return
        final_hash = calculate_sha256(local_source)
        if not final_hash:
            print("ОШИБКА: Не удалось вычислить хеш файла.")
            return
    else:
        print("ОШИБКА: Необходимо указать либо --source (путь к локальному файлу), либо --hash.")
        return

    if not target_path.startswith('/'):
        target_path = '/' + target_path

    whitelist[target_path] = {
        'hash': final_hash,
        'type': 'manual_added',
        'mime': 'unknown/manual'
    }

    with open(whitelist_file, 'w') as f:
        json.dump(whitelist, f, indent=2)
    
    print(f"УСПЕХ: Файл {target_path} добавлен в whitelist.")
    print(f"Хеш: {final_hash}")

def remove_file_from_whitelist(target_path, whitelist_file='whitelist.json'):
    if not os.path.exists(whitelist_file):
        print(f"ОШИБКА: Файл {whitelist_file} не найден.")
        return

    with open(whitelist_file, 'r') as f:
        whitelist = json.load(f)

    if not target_path.startswith('/'):
        target_path = '/' + target_path

    if target_path in whitelist:
        del whitelist[target_path]
        with open(whitelist_file, 'w') as f:
            json.dump(whitelist, f, indent=2)
        print(f"УСПЕХ: Файл {target_path} удален из whitelist.")
    else:
        print(f"ПРЕДУПРЕЖДЕНИЕ: Файл {target_path} не найден в белом списке.")


def get_tracee_arg(event, arg_name):
    args = event.get('args', [])
    if isinstance(args, list):
        for arg in args:
            if arg.get('name') == arg_name:
                return arg.get('value')
    return None

def get_container_pid(container_id):
    cmd = f"docker inspect --format '{{{{.State.Pid}}}}' {container_id}"
    result = run_command(cmd, capture=True)
    if result and result.strip().isdigit():
        return result.strip()
    return None

def monitor_container(container_id, whitelist_file='whitelist.json'):
    print(f"Запуск мониторинга контейнера {container_id}...")
    
    if not os.path.exists(whitelist_file):
        print("Ошибка: whitelist.json не найден.")
        return

    with open(whitelist_file) as f:
        whitelist = json.load(f)

    host_pid = get_container_pid(container_id)
    if not host_pid:
        print("Ошибка: Не удалось получить PID контейнера.")
        return
    
    print(f"PID контейнера: {host_pid}. Доступ через /proc/{host_pid}/root/")

    tracee_cmd = (
        f"docker run --name tracee_monitor --rm --privileged "
        f"--pid=host --cgroupns=host --uts=host "
        f"-v /sys/kernel/debug:/sys/kernel/debug "
        f"-v /var/run/docker.sock:/var/run/docker.sock "
        f"-v /etc/os-release:/etc/os-release-host:ro "
        f"aquasec/tracee:latest "
        f"--output json "
        f"--scope container={container_id} "
        f"--events execve "
    )

    proc = subprocess.Popen(tracee_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    print("eBPF-сенсор активирован. (Ctrl+C для выхода)")
    
    try:
        for line in proc.stdout:
            try:
                line = line.strip()
                if not line: continue
                event = json.loads(line)
                
                if not isinstance(event, dict) or 'eventName' not in event: continue

                if event.get('eventName') == 'execve':
                    path = get_tracee_arg(event, 'pathname')
                    
                    if path:
                        if path not in whitelist:
                            print(f"\033[91m[ALERT]\033[0m Неизвестный путь: {path}")
                            continue
                        
                        host_file_path = f"/proc/{host_pid}/root{path}"
                        current_hash = calculate_sha256(host_file_path)
                        
                        expected_hash = whitelist.get(path, {}).get('hash')
                        
                        if current_hash is None:
                            print(f"\033[93m[WARN]\033[0m Файл недоступен (возможно удален): {path}")
                        elif current_hash != expected_hash:
                            print(f"\033[91m[ALERT]\033[0m ПОДМЕНА ФАЙЛА (HASH MISMATCH): {path}")
                            print(f"         Ожидалось: {expected_hash[:10]}...")
                            print(f"         Реально:   {current_hash[:10]}...")
                        else:
                            print(f"\033[92m[OK]\033[0m Разрешенный процесс: {path}")

            except json.JSONDecodeError: continue
    except KeyboardInterrupt:
        print("\nМониторинг остановлен.")
    finally:
        proc.terminate()

if __name__ == '__main__':
    if os.geteuid() != 0:
        print("\n\033[91mОШИБКА: Скрипт должен быть запущен через sudo!\033[0m\n")
        sys.exit(1)

    parser = argparse.ArgumentParser(description='SBOM-Guard eBPF Tool')
    subparsers = parser.add_subparsers(dest='command')
    
    parser_sbom = subparsers.add_parser('generate-sbom')
    parser_sbom.add_argument('image')
    
    parser_wl = subparsers.add_parser('generate-whitelist')
    parser_wl.add_argument('image')
    
    parser_add = subparsers.add_parser('add-file', help='Добавить файл в белый список вручную')
    parser_add.add_argument('path', help='Путь к файлу внутри контейнера (например /usr/local/bin/myapp)')
    parser_add.add_argument('--source', help='Путь к локальному файлу для вычисления хеша')
    parser_add.add_argument('--hash', help='Явное указание SHA-256 хеша')

    parser_rm = subparsers.add_parser('remove-file', help='Удалить файл из белого списка')
    parser_rm.add_argument('path', help='Путь к файлу внутри контейнера')

    parser_mon = subparsers.add_parser('monitor')
    parser_mon.add_argument('container_id')

    args = parser.parse_args()

    if args.command == 'generate-sbom':
        generate_sbom(args.image)
    elif args.command == 'generate-whitelist':
        generate_whitelist(args.image)
    elif args.command == 'add-file':
        add_file_to_whitelist(args.path, local_source=args.source, provided_hash=args.hash)
    elif args.command == 'remove-file':
        remove_file_from_whitelist(args.path)
    elif args.command == 'monitor':
        monitor_container(args.container_id)
    else:
        parser.print_help()

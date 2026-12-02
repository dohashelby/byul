# Sourced by the setup scripts. Keep dev/reference results separate.
LAB_PROFILE=${LAB_PROFILE:-dev}
case "$LAB_PROFILE" in
  dev)
    MIN_CPU=8; MIN_MEMORY_KIB=29360128
    ENGINE_CPU_REQUEST=2; ENGINE_CPU_LIMIT=4
    ENGINE_MEMORY_REQUEST=8Gi; ENGINE_MEMORY_LIMIT=16Gi
    ;;
  reference)
    MIN_CPU=16; MIN_MEMORY_KIB=62914560
    ENGINE_CPU_REQUEST=4; ENGINE_CPU_LIMIT=8
    ENGINE_MEMORY_REQUEST=12Gi; ENGINE_MEMORY_LIMIT=24Gi
    ;;
  *) echo 'LAB_PROFILE must be dev or reference'; return 1 ;;
esac
[[ $(nproc) -ge $MIN_CPU ]] || { echo "Insufficient CPU for $LAB_PROFILE"; return 1; }
profile_memory_kib=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
[[ "$profile_memory_kib" -ge $MIN_MEMORY_KIB ]] || { echo "Insufficient RAM for $LAB_PROFILE"; return 1; }
export LAB_PROFILE ENGINE_CPU_REQUEST ENGINE_CPU_LIMIT ENGINE_MEMORY_REQUEST ENGINE_MEMORY_LIMIT

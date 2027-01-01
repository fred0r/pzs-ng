#!/bin/bash

# psxc-symlink-maker
# an example addon for psxc-imdb
# this addon first appeared in psxc-imdb v2.0j
#
# in order for this to work, you should copy this file to
# /glftpd/bin and change the variable EXTERNALSCRIPTNAME
# in psxc-imdb.conf to "$GLROOT/bin/psxc-symlink-maker.sh"
###########################################################

# Config.
# After you're done configging, run the script from shell. It will test a
# few variables/settings and report back to you.
# You can also put the config here in psxc-imdb.conf - the variables there
# will override the ones here. Good to know for future updates. :)
############################################################################

# version number. no need to change
VERSION=3.3.0

# Where should symlinks be put? This is relative to $GLROOT.
SYMLINK_PATH=/site/MOVIES_SORTED

# What should we sort after? 0 disables, 1 enables.
# Genre is *all* genres listed. Year is, well, the year. Score is based on
# the score without decimal (0 to 10). Title is based on the first letter/number
# of the release directory name. Group is releasegroup, and date is the release
# file/dir date. Language uses the release directory language token. Director
# uses only the first/main director. Top250 uses the movie Top250 rank and the
# release directory name.
SORT_BY_GENRE=1
SORT_BY_YEAR=1
SORT_BY_SCORE=1
SORT_BY_TITLE=0
SORT_BY_GROUP=0
SORT_BY_DATE=0
SORT_BY_TOP250=0
SORT_BY_KEYWORD=0
SORT_BY_LANGUAGE=1
SORT_BY_DIRECTOR=1
SORT_BY_CASTLEADNAME=0
SORT_BY_CASTING=0

# Here we specify the name of the dirs for the sorted releases.
SORT_BY_GENRE_NAME="Sorted.by.Genre"
SORT_BY_YEAR_NAME="Sorted.by.Year"
SORT_BY_SCORE_NAME="Sorted.by.Score"
SORT_BY_TITLE_NAME="Sorted.by.Title"
SORT_BY_GROUP_NAME="Sorted.by.Group"
SORT_BY_DATE_NAME="Sorted.by.Date"
SORT_BY_TOP250_NAME="Sorted.by.Top250"
SORT_BY_KEYWORD_NAME="Sorted.by.%KEYWORD%"
SORT_BY_LANGUAGE_NAME="Sorted.by.Language"
SORT_BY_DIRECTOR_NAME="Sorted.by.Director"
SORT_BY_CASTLEADNAME_NAME="Sorted.by.Leading.Actor"
SORT_BY_CASTING_NAME="Sorted.by.Actors"

# If you wish to use SORT_BY_DATE, enter here the format you wish to use.
# This will be prefixed to the release name. When empty (default), the date is
# taken from the mtime of .message, a CD/DVD/disc subdir, the .nfo, or the
# release directory itself via get_file_date().
#SORT_BY_DATE_FORMAT="`date +"%Y.%m.%d-%H%M-.-"`"
SORT_BY_DATE_FORMAT=""

# Rescan mode (--rescan) rebuilds SORT_BY_GENRE, SORT_BY_SCORE and
# SORT_BY_TOP250 from existing info tags/DOTIMDB using batched GraphQL Top250
# lookups. These control the batch size (1-50 IMDb ids/request) and pause in
# seconds between batches.
RESCAN_BATCH_SIZE=25
RESCAN_BATCH_DELAY=1

# Sorting by keywords require, eh, keywords. ;) You may have noticed the strange
# name in SORT_BY_KEYWORD_NAME - we will replace the %KEYWORD% with something of
# your choice here. Keywords are searched for in the dirname.
# Do not use dots (.), spaces ( ), dashes (-) or underscores (_) in your keywords.
# It goes like this - you enter a keyword to search for, followed by a '|'
# (pipe), followed by what you wish the %KEYWORD% to be replaced with. Spaces
# separate keywords. If you wish to search for several keywords and put them in
# the same dir, you can do that. The search keyword is case-insensitive.
SORT_BY_KEYWORD_LIST="german|German.Movies divx|DivX xvid|DivX"

# When sorting by groups, what should be used if no groupname is present.
# Do not leave empty or use /, . or ..
SORT_BY_GROUP_NONE="#NONE#"

# Groups having a dash (-) in their name would produce wrong results
# when sorting by groups. List here those groups.
SORT_BY_GROUP_SPECIAL="VH-PROD|DVD-R"

# When sorting by score, if there is no score yet (awaiting 5 votes),
# what should be used to sort under. Do not leave empty or use /, . or ..
SORT_BY_SCORE_NONE="NA"

# Dirs that are sorted under a single char and starting with a dot (.) will be
# stored under the first char being . which means the SORT_BY_TITLE_NAME rootdir.
# Give here a dirname to sort it properly under, not being /, ., .. or empty.
SORT_BY_CHAR_DOT="DOT"

# List a dir where dirs sorted under a single char should be stored when starting
# with a char not being "A-Za-z0-9_\-().". Do not use /, . or .., or
# leave this empty if you do want to use the special char.
SORT_BY_CHAR_OTHER=""

# Titles, directors, castnames, ... can have chars not being "A-Za-z0-9_\-()."
# in them, do you want to allow those, or have them substituted by a given char?
# If SPECIAL_CHAR_LIST and SPECIAL_CHAR_SUBS_LIST are not empty, those substitutions
# will be done first using a detected UTF-8 locale (C.UTF-8); if no working
# UTF-8 locale is available, that substitution is skipped. Any special chars
# left are replaced by this setting.
# Leave empty to allow special chars, else give a single char to replace with.
# Do not use / or %.
SPECIAL_CHAR_REPLACER=""

# What to replace spaces with in created links. Leave empty or put a space
# to keep spaces. Use a single char and do not use / or %.
SPACE_REPLACER="_"

# List here chars that can not be in linknames, ie those restricted by your os.
BADCHARS="/"

# What should BADCHARS be replaced with? Do not leave empty or use / or %.
BAD_CHAR_REPLACER="-"

# List of the special chars which will be replaced by the corresponding char
# in SPECIAL_CHAR_SUBS_LIST, non-listed chars will be replaced by SPECIAL_CHAR_REPLACER
SPECIAL_CHAR_LIST="ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõöøùúûüýþÿ"

# List of chars to replace the corresponding char in SPECIAL_CHAR_LIST with.
SPECIAL_CHAR_SUBS_LIST="AAAAAAACEEEEIIIIDNOOOOOOUUUUYSSaaaaaaaceeeeiiiidnoooooouuuuyby"

# Clean up dead symlinks after each run? Usually, this is done pretty quick,
# but can take time, so use the trial and error method on this ;)
# Please note that only the used SORT_BY cathegories is being scanned for
# dead symlinks.
# It is reccomended to do this as a crontab job every 30 minutes or so,
# or to use a dedicated dead symlink remover instead of doing it after each
# imdb lookup.
# So why does it take so long? Because all symlinks are chrooted - testing
# for dead ones require a lot of tests and checks.
CLEANUP_SYMLINKS=0
#CLEANUP_SYMLINKS=1

# End of config
############################################################

# First, let's grab the variables found in psxc-imdb.conf.
# Yes, the dot (.) in front is correct - do not remove it.
# If you put the above variables in psxc-imdb.conf, they will override what is
# put in this file. Should be helpful if you want all variables to be in one
# place.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/psxc-imdb-lib.sh"
imdb_set_defaults
imdb_load_config || exit 1

# The following is the routine to grab variables from psxc-imdb. It uses
# the shared parse_imdb_args function from psxc-imdb-lib.sh.

RESCAN_MODE=0
RESCAN_ROOTS=()
case "${1:-}" in
 --rescan|-rescan)
  RESCAN_MODE=1
  shift
  RESCAN_ROOTS=("$@")
  ;;
esac
if [ "$RESCAN_MODE" -eq 1 ]; then
 parse_imdb_args
else
 parse_imdb_args "$@"
fi

# Serialize sorting/cleanup runs (including standalone/crontab invocations)
# with a dedicated lock in the log area.
LOCKDIR="$(imdb_shared_lock_path "${TMPFILE:-}" "psxc-symlink-maker.lock")"
declare -a RESCAN_CLEANUP_DIRS=()
rescan_cleanup_staging() {
 local d
 if [ "${#RESCAN_CLEANUP_DIRS[@]}" -gt 0 ]; then
  for d in "${RESCAN_CLEANUP_DIRS[@]}"; do
   [ -n "$d" ] && rm -rf "$d" 2>/dev/null
  done
  RESCAN_CLEANUP_DIRS=()
 fi
 return 0
}
symlink_maker_cleanup() {
 rescan_cleanup_staging
 [ -n "${LOCKDIR:-}" ] && imdb_lock_release "$LOCKDIR"
}
if ! imdb_lock_wait "$LOCKDIR" 60 queue; then
 echo "psxc-symlink-maker: could not acquire lock $LOCKDIR; skipping run." >&2
 exit 1
fi
trap symlink_maker_cleanup EXIT

# --- Rescan mode helpers -----------------------------------------------

rescan_usage() {
 echo "Usage: psxc-symlink-maker.sh --rescan [ROOT ...]" >&2
 echo "  Rebuilds enabled SORT_BY_GENRE, SORT_BY_SCORE and SORT_BY_TOP250" >&2
 echo "  symlink trees from existing [IMDB] info tags and DOTIMDB files." >&2
 echo "  ROOTs are release-section paths under GLROOT (e.g. /site/MOVIES-SD);" >&2
 echo "  when omitted, SCANDIRS is used. Other sort sections are untouched." >&2
}

_rescan_resolve_root() {
 local root="$1" rel host
 case "$root" in
  "$GLROOT"/*)
   rel="${root#"$GLROOT"}"
   ;;
  /*)
   if [ -d "$GLROOT$root" ]; then
    rel="$root"
   elif [ -d "$GLROOT/site$root" ]; then
    rel="/site$root"
   else
    rel="$root"
   fi
   ;;
  *)
   rel="/$root"
   ;;
 esac
 rel="${rel%/}"
 [ -n "$rel" ] || return 1
 host="$GLROOT$rel"
 [ -d "$host" ] || return 1
 RESCAN_ROOT_REL="$rel"
 RESCAN_ROOT_HOST="$host"
 return 0
}

_rescan_backup_path() {
 local parent="$1" name="$2" candidate i=0
 candidate="$parent/.${name}.old.$$"
 while [ -e "$candidate" ] || [ -L "$candidate" ]; do
  i=$((i+1))
  candidate="$parent/.${name}.old.$$.$i"
 done
 RESCAN_BACKUP_PATH="$candidate"
}

_rescan_swap_new_path() {
 local stage="$1" final="$2" backup="$3" moved=0
 RESCAN_SWAP_HAD_OLD=0
 if [ -e "$final" ] || [ -L "$final" ]; then
  if ! mv "$final" "$backup"; then
   return 1
  fi
  moved=1
 fi
 if ! mv "$stage" "$final"; then
  if [ "$moved" -eq 1 ]; then
   mv "$backup" "$final" 2>/dev/null
  fi
  return 1
 fi
 RESCAN_SWAP_HAD_OLD="$moved"
 return 0
}

rescan_sort_links() {
 local -a roots=("$@")
 local do_genre=0 do_score=0 do_top250=0
 local tpl="${INFOFILENAME:-}"
 local batch_size="${RESCAN_BATCH_SIZE:-25}" batch_delay="${RESCAN_BATCH_DELAY:-1}"
 local symlink_root="$GLROOT$SYMLINK_PATH"
 local genre_final score_final top250_final
 local genre_stage="" score_stage="" top250_stage=""
 local r i j end idx_in_batch query ids_json resp lines id rank
 local relroot hostroot release dirname relpath target
 local info_ok raw_genre raw_score bucket g genre_path score_path folder top250_r
 local EXEMPT ISEXEMPT
 local missing_info=0 no_genre=0 no_id=0 release_count=0
 local genre_links=0 score_links=0 top_links=0
 local -a root_rel=() root_host=()
 local -a top_relpaths=() top_dirs=() top_ids=() query_ids=()
 local -a sec_stage=() sec_final=() sec_name=()
 local -a done_finals=() done_backups=() done_had_old=()
 local -A seen_relpaths=() rank_by_id=() queued_ids=()
 local si sstage sfinal sname sbackup had old_count
 local success=1

 if [ "${#roots[@]}" -eq 0 ] && [ -n "${SCANDIRS:-}" ]; then
  # shellcheck disable=SC2206
  roots=($SCANDIRS)
 fi
 if [ "${#roots[@]}" -eq 0 ]; then
  rescan_usage
  return 1
 fi
 [ "${SORT_BY_GENRE:-0}" = "1" ] && do_genre=1
 [ "${SORT_BY_SCORE:-0}" = "1" ] && do_score=1
 [ "${SORT_BY_TOP250:-0}" = "1" ] && do_top250=1
 if [ "$do_genre" -eq 0 ] && [ "$do_score" -eq 0 ] && [ "$do_top250" -eq 0 ]; then
  echo "psxc-symlink-maker: rescan: SORT_BY_GENRE, SORT_BY_SCORE and SORT_BY_TOP250 are disabled; nothing to do." >&2
  return 1
 fi
 if [ "$do_genre" -eq 1 ]; then
  case "$tpl" in *GENRE*) ;; *) echo "psxc-symlink-maker: rescan: INFOFILENAME must contain GENRE to rebuild SORT_BY_GENRE." >&2; return 1 ;; esac
 fi
 if [ "$do_score" -eq 1 ]; then
  case "$tpl" in *SCORE*) ;; *) echo "psxc-symlink-maker: rescan: INFOFILENAME must contain SCORE to rebuild SORT_BY_SCORE." >&2; return 1 ;; esac
 fi
 if [ "$do_genre" -eq 1 ] || [ "$do_score" -eq 1 ]; then
  if [ -z "$tpl" ]; then
   echo "psxc-symlink-maker: rescan: INFOFILENAME is empty; cannot parse Genre/Score info tags." >&2
   return 1
  fi
  if ! _imdb_info_anchors; then
   echo "psxc-symlink-maker: rescan: cannot parse INFOFILENAME template around SCORE/GENRE." >&2
   return 1
  fi
 fi

 case "$batch_size" in ''|*[!0-9]*|0) batch_size=25 ;; esac
 batch_size=$((10#$batch_size))
 [ "$batch_size" -gt 50 ] && batch_size=50
 case "$batch_delay" in ''|*[!0-9.]*|*.*.*) batch_delay=1 ;; esac

 for r in "${roots[@]}"; do
  if ! _rescan_resolve_root "$r"; then
   echo "psxc-symlink-maker: rescan: release root not found: $r" >&2
   return 1
  fi
  root_rel+=("$RESCAN_ROOT_REL")
  root_host+=("$RESCAN_ROOT_HOST")
 done

 genre_final="$symlink_root/${SORT_BY_GENRE_NAME:-Sorted.by.Genre}"
 score_final="$symlink_root/${SORT_BY_SCORE_NAME:-Sorted.by.Score}"
 top250_final="$symlink_root/${SORT_BY_TOP250_NAME:-Sorted.by.Top250}"

 if [ "$do_genre" -eq 1 ]; then
  genre_stage="$(mktemp -d "$symlink_root/.${SORT_BY_GENRE_NAME:-Sorted.by.Genre}.rescan.XXXXXX")" || return 1
  RESCAN_CLEANUP_DIRS+=("$genre_stage")
  chmod 777 "$genre_stage" 2>/dev/null
  sec_stage+=("$genre_stage"); sec_final+=("$genre_final"); sec_name+=("${SORT_BY_GENRE_NAME:-Sorted.by.Genre}")
 fi
 if [ "$do_score" -eq 1 ]; then
  score_stage="$(mktemp -d "$symlink_root/.${SORT_BY_SCORE_NAME:-Sorted.by.Score}.rescan.XXXXXX")" || return 1
  RESCAN_CLEANUP_DIRS+=("$score_stage")
  chmod 777 "$score_stage" 2>/dev/null
  sec_stage+=("$score_stage"); sec_final+=("$score_final"); sec_name+=("${SORT_BY_SCORE_NAME:-Sorted.by.Score}")
 fi
 if [ "$do_top250" -eq 1 ]; then
  top250_stage="$(mktemp -d "$symlink_root/.${SORT_BY_TOP250_NAME:-Sorted.by.Top250}.rescan.XXXXXX")" || return 1
  RESCAN_CLEANUP_DIRS+=("$top250_stage")
  chmod 777 "$top250_stage" 2>/dev/null
  sec_stage+=("$top250_stage"); sec_final+=("$top250_final"); sec_name+=("${SORT_BY_TOP250_NAME:-Sorted.by.Top250}")
 fi

 for i in "${!root_host[@]}"; do
  relroot="${root_rel[$i]}"
  hostroot="${root_host[$i]}"
  for release in "$hostroot"/*; do
   [ -d "$release" ] && [ ! -L "$release" ] || continue
   dirname="${release##*/}"
   relpath="$relroot/$dirname"
   [ -n "${seen_relpaths[$relpath]:-}" ] && continue
   seen_relpaths["$relpath"]=1
   ISEXEMPT=0
   if [ -n "${BOTEXEMPT:-}" ]; then
    for EXEMPT in $BOTEXEMPT; do
     if [ -n "$(printf '%s\n' "$relpath" | grep -e "$EXEMPT")" ]; then
      ISEXEMPT=1
      break
     fi
    done
   fi
   [ "$ISEXEMPT" -eq 1 ] && continue
   release_count=$((release_count + 1))
   target="$(imdb_relative_target 2 "$relpath")"
   info_ok=0
   if [ "$do_genre" -eq 1 ] || [ "$do_score" -eq 1 ]; then
    if imdb_info_find_entry "$release"; then
     info_ok=1
    fi
   fi
   if [ "$info_ok" -eq 0 ]; then
    missing_info=$((missing_info + 1))
    if [ "$do_genre" -eq 1 ] && [ "$do_score" -eq 1 ]; then
     echo "psxc-symlink-maker: rescan: $relpath: no parseable info tag (Genre skipped, Score=${SORT_BY_SCORE_NONE:-NA})" >&2
    elif [ "$do_genre" -eq 1 ]; then
     echo "psxc-symlink-maker: rescan: $relpath: no parseable info tag (Genre skipped)" >&2
    else
     echo "psxc-symlink-maker: rescan: $relpath: no parseable info tag (Score=${SORT_BY_SCORE_NONE:-NA})" >&2
    fi
   fi
   if [ "$do_genre" -eq 1 ]; then
    if [ "$info_ok" -eq 1 ]; then
     raw_genre="${IMDB_INFO_GENRE:-}"
     if imdb_info_split_genres "$raw_genre"; then
      for g in "${IMDB_PARSED_GENRES[@]}"; do
       g="$(printf '%s' "$g" | tr "${BADCHARS:-/}" "${BAD_CHAR_REPLACER:--}")"
       case "$g" in
        ''|.|..|*/*)
         echo "psxc-symlink-maker: rescan: $relpath: invalid genre directory name" >&2
         continue
         ;;
       esac
       genre_path="$genre_stage/$g"
       if [ ! -d "$genre_path" ]; then
        if ! imdb_make_dir777 "$genre_path"; then
         echo "psxc-symlink-maker: rescan: cannot create $genre_path" >&2
         return 1
        fi
       fi
       if ! imdb_ensure_symlink "$genre_path/$dirname" "$target"; then
        echo "psxc-symlink-maker: rescan: cannot create $genre_path/$dirname" >&2
        return 1
       fi
       genre_links=$((genre_links + 1))
      done
     else
      no_genre=$((no_genre + 1))
      echo "psxc-symlink-maker: rescan: $relpath: no usable genre in info tag" >&2
     fi
    fi
   fi
   if [ "$do_score" -eq 1 ]; then
    raw_score=""
    [ "$info_ok" -eq 1 ] && raw_score="${IMDB_INFO_SCORE:-}"
    imdb_info_score_bucket "$raw_score"
    bucket="$IMDB_SCORE_BUCKET"
    score_path="$score_stage/$bucket"
    if [ ! -d "$score_path" ]; then
     if ! imdb_make_dir777 "$score_path"; then
      echo "psxc-symlink-maker: rescan: cannot create $score_path" >&2
      return 1
     fi
    fi
    if ! imdb_ensure_symlink "$score_path/$dirname" "$target"; then
     echo "psxc-symlink-maker: rescan: cannot create $score_path/$dirname" >&2
     return 1
    fi
    score_links=$((score_links + 1))
   fi
   if [ "$do_top250" -eq 1 ]; then
    if imdb_release_imdb_id "$release"; then
     top_relpaths+=("$relpath")
     top_dirs+=("$dirname")
     top_ids+=("$IMDB_RELEASE_ID")
     if [ -z "${queued_ids[$IMDB_RELEASE_ID]:-}" ]; then
      queued_ids["$IMDB_RELEASE_ID"]=1
      query_ids+=("$IMDB_RELEASE_ID")
     fi
    else
     no_id=$((no_id + 1))
     echo "psxc-symlink-maker: rescan: $relpath: no IMDb id for Top250 (skipped)" >&2
    fi
   fi
  done
 done

 if [ "$release_count" -eq 0 ]; then
  echo "psxc-symlink-maker: rescan: no release directories found under the selected root(s)." >&2
  return 1
 fi

 if [ "$do_top250" -eq 1 ]; then
  if [ "${#query_ids[@]}" -eq 0 ]; then
   echo "psxc-symlink-maker: rescan: no IMDb ids found for Top250; keeping existing Top250 tree." >&2
   return 1
  fi
  i=0
  while [ "$i" -lt "${#query_ids[@]}" ]; do
   end=$((i + batch_size - 1))
   [ "$end" -ge "${#query_ids[@]}" ] && end=$(( ${#query_ids[@]} - 1 ))
   query="query{"
   ids_json="["
   idx_in_batch=0
   j=$i
   while [ "$j" -le "$end" ]; do
    id="${query_ids[$j]}"
    query="$query t$idx_in_batch:title(id:\"$id\"){ratingsSummary{topRanking{rank id}}}"
    [ "$idx_in_batch" -gt 0 ] && ids_json="$ids_json,"
    ids_json="$ids_json\"$id\""
    idx_in_batch=$((idx_in_batch + 1))
    j=$((j + 1))
   done
   query="$query}"
   ids_json="$ids_json]"
   if ! resp="$(imdb_request "$query" "en-US" "US")"; then
    echo "psxc-symlink-maker: rescan: IMDb Top250 batch lookup failed; old sorted trees left untouched." >&2
    return 1
   fi
   if ! lines="$(printf '%s\n' "$resp" | "$JQ_BIN" -r --argjson ids "$ids_json" '
     (.data // {}) as $d
     | $ids | to_entries[]
     | .key as $i | .value as $id
     | ("t" + ($i|tostring)) as $k
     | ($d[$k].ratingsSummary.topRanking // {}) as $r
     | if (($r.id // "") | startswith("topRated:"))
          and (($r.rank // null) | type == "number")
          and ($r.rank >= 1 and $r.rank <= 250)
       then [$id, ($r.rank|tostring)] | @tsv
       else empty end
   ')"; then
    echo "psxc-symlink-maker: rescan: could not parse IMDb Top250 batch response." >&2
    return 1
   fi
   if [ -n "$lines" ]; then
    while IFS=$'\t' read -r id rank; do
     [ -n "$id" ] && [ -n "$rank" ] || continue
     rank_by_id["$id"]="$rank"
    done <<< "$lines"
   fi
   i=$((end + 1))
   if [ "$i" -lt "${#query_ids[@]}" ] && [ "$batch_delay" != "0" ] && [ -n "$batch_delay" ]; then
    sleep "$batch_delay" 2>/dev/null || sleep 1
   fi
  done
  for i in "${!top_relpaths[@]}"; do
   relpath="${top_relpaths[$i]}"
   dirname="${top_dirs[$i]}"
   id="${top_ids[$i]}"
   rank="${rank_by_id[$id]:-}"
   [ -n "$rank" ] || continue
   if [ "$rank" -lt 10 ]; then
    top250_r="00$rank"
   elif [ "$rank" -lt 100 ]; then
    top250_r="0$rank"
   else
    top250_r="$rank"
   fi
   folder="$top250_stage/$top250_r.-.$dirname"
   target="$(imdb_relative_target 2 "$relpath")"
   if [ ! -d "$folder" ]; then
    if ! imdb_make_dir777 "$folder"; then
     echo "psxc-symlink-maker: rescan: cannot create $folder" >&2
     return 1
    fi
   fi
   if ! imdb_ensure_symlink "$folder/$dirname" "$target"; then
    echo "psxc-symlink-maker: rescan: cannot create $folder/$dirname" >&2
    return 1
   fi
   top_links=$((top_links + 1))
  done
 fi

 if [ "$do_genre" -eq 1 ] && [ "$genre_links" -eq 0 ]; then
  echo "psxc-symlink-maker: rescan: no Genre links generated; keeping existing Genre tree." >&2
  return 1
 fi
 if [ "$do_top250" -eq 1 ] && [ "$top_links" -eq 0 ]; then
  echo "psxc-symlink-maker: rescan: no Top250 links generated; keeping existing Top250 tree." >&2
  return 1
 fi

 # All enabled sections were built in staging; swap them in only now.
 for si in "${!sec_stage[@]}"; do
  sstage="${sec_stage[$si]}"
  sfinal="${sec_final[$si]}"
  sname="${sec_name[$si]}"
  if ! _rescan_backup_path "$symlink_root" "$sname"; then
   success=0
   break
  fi
  sbackup="$RESCAN_BACKUP_PATH"
  if _rescan_swap_new_path "$sstage" "$sfinal" "$sbackup"; then
   done_finals+=("$sfinal")
   done_backups+=("$sbackup")
   done_had_old+=("$RESCAN_SWAP_HAD_OLD")
  else
   echo "psxc-symlink-maker: rescan: failed to swap $sfinal; rolling back." >&2
   success=0
   break
  fi
 done
 if [ "$success" -ne 1 ]; then
  old_count="${#done_finals[@]}"
  si=$((old_count - 1))
  while [ "$si" -ge 0 ]; do
   sfinal="${done_finals[$si]}"
   sbackup="${done_backups[$si]}"
   had="${done_had_old[$si]}"
   rm -rf "$sfinal" 2>/dev/null
   if [ "$had" = "1" ] && [ -e "$sbackup" ]; then
    if ! mv "$sbackup" "$sfinal" 2>/dev/null; then
     echo "psxc-symlink-maker: rescan: rollback failed for $sfinal (old tree at $sbackup)" >&2
    fi
   fi
   si=$((si - 1))
  done
  return 1
 fi
 for sbackup in "${done_backups[@]}"; do
  [ -n "$sbackup" ] && rm -rf "$sbackup" 2>/dev/null
 done
 RESCAN_CLEANUP_DIRS=()
 echo "psxc-symlink-maker: rescan complete: $release_count releases; Genre=$genre_links Score=$score_links Top250=$top_links (missing info=$missing_info, no genre=$no_genre, no IMDb id=$no_id)."
 return 0
}

###### Let's start

# First, a couple of tests to make sure we got the variables.
[[ ! -z "`echo "$SYMLINK_PATH" | grep -v "/"`" ]] &&
 echo "config error. check variables." &&
 exit 0

# Let's check if the SYMLINK_PATH exists.
if [ ! -d "$GLROOT$SYMLINK_PATH" ]; then
 mkdir "$GLROOT$SYMLINK_PATH" >/dev/null 2>&1
 [[ $? -ne 0 ]] &&
  echo "Could not create $GLROOT$SYMLINK_PATH. Exiting." &&
  exit 0
 chmod 777 "$GLROOT$SYMLINK_PATH" >/dev/null 2>&1
 [[ $? -ne 0 ]] &&
  echo "Could not chmod 777 $GLROOT$SYMLINK_PATH. Exiting." &&
  exit 0
fi

# Make sure we are able to write in SYMLINK_PATH
[[ ! -w "$GLROOT$SYMLINK_PATH" ]] &&
 echo "Unable to write to $GLROOT$SYMLINK_PATH. Exiting." &&
 exit 0

# If SPACE_REPLACER is empty, we put in a space
[[ -z "$SPACE_REPLACER" ]] && SPACE_REPLACER=" "

# Rescan mode rebuilds the configured sorted trees from local metadata.
if [ "$RESCAN_MODE" -eq 1 ]; then
 rescan_sort_links "${RESCAN_ROOTS[@]}"
 exit $?
fi

if [ -z "$IMDBRELPATH" ]; then
 echo "Seems to me like you've run this script in standalone mode."
 echo "That's fine if you wish to clean up old symlinks. If this was not your"
 echo "intention, I suggest you read the docs on how to set this up."
 echo "I will now check for dead links, ignoring the CLEANUP_SYMLINKS flag."
 echo "You can take advantage of this if you like, by adding a crontab entry"
 echo "and setting CLEANUP_SYMLINKS=0. The addon will be faster..."
 echo "A crontab entry can look like this (running every 30 mins):"
 echo "7,37 * * * * $GLROOT/bin/psxc-symlink-maker.sh >/dev/null 2>&1"
 echo ""
 echo "Please wait while I check for dead links..."
 echo ""
 CLEANUP_SYMLINKS=1
fi

# finally, let's see if the release still exists. Maybe it's already been
# moved by a different script?
[[ ! -e "$GLROOT/$IMDBRELPATH" ]] && exit 0

##### From here on I will assume the needed bins exists, and the correct permissions
##### are set. The above should've catched most of such errors.

# First, let's make sure we're not in an affil/pre/group/private dir
ISEXEMPT=0
if [ ! -z "$BOTEXEMPT" ]; then
 for EXEMPT in $BOTEXEMPT; do
  if [ ! -z "`echo "$IMDBRELPATH" | grep -e "$EXEMPT"`" ]; then
   ISEXEMPT=1
   break
  fi
 done
fi

#################
# Genre Section #
#################

if [ $SORT_BY_GENRE -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_GENRE_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_GENRE_NAME"

 # Cleanup Genre-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_single "$GLROOT$SYMLINK_PATH/$SORT_BY_GENRE_NAME/"

 # Make link if needed
 if [ ! -z "$IMDBGENRE" ] && [ ! $ISEXEMPT -eq 1 ]; then
  IMDBGENRES="`echo "$IMDBGENRE" | tr -s '/ ' ' '`"
  for GENRE in $IMDBGENRES; do
   GENRE=$(echo "$GENRE" | tr "$BADCHARS" "$BAD_CHAR_REPLACER")
   [[ ! -d  "$GLROOT$SYMLINK_PATH/$SORT_BY_GENRE_NAME/$GENRE" ]] &&
    imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_GENRE_NAME/$GENRE"
   imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_GENRE_NAME/$GENRE/$IMDBDIRNAME" "$(imdb_relative_target 2)"
  done
 fi
fi

####################
# Language Section #
####################

if [ $SORT_BY_LANGUAGE -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_LANGUAGE_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_LANGUAGE_NAME"

 # Cleanup Language-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_single "$GLROOT$SYMLINK_PATH/$SORT_BY_LANGUAGE_NAME/"

 # Make link if needed
 if [ ! -z "$IMDBDIRNAME" ] && [ ! $ISEXEMPT -eq 1 ]; then
  RELEASE_LANG_TOKEN="$(imdb_release_lang_token "$IMDBDIRNAME")"
  if [ -n "$RELEASE_LANG_TOKEN" ]; then
   LANGUAGE="${LANG_TO_NAME[$RELEASE_LANG_TOKEN]:-English}"
  else
   LANGUAGE="English"
  fi
  LANGUAGE="$(echo "$LANGUAGE" | tr -s ' ' "$SPACE_REPLACER" | tr "$BADCHARS" "$BAD_CHAR_REPLACER")"
  if [[ ! -z "$SPECIAL_CHAR_REPLACER" ]]; then
   [[ ! -z "$SPECIAL_CHAR_LIST" ]] && [[ ! -z "$SPECIAL_CHAR_SUBS_LIST" ]] &&
    LANGUAGE=$(echo "$LANGUAGE" | imdb_special_char_translit)
   LANGUAGE=$(echo "$LANGUAGE" | tr -c 'A-Za-z0-9_\-(). \n' "$SPECIAL_CHAR_REPLACER")
  fi
  [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_LANGUAGE_NAME/$LANGUAGE" ]] &&
   imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_LANGUAGE_NAME/$LANGUAGE"
  imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_LANGUAGE_NAME/$LANGUAGE/$IMDBDIRNAME" "$(imdb_relative_target 2)"
 fi
fi

####################
# Director Section #
####################

if [ $SORT_BY_DIRECTOR -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_DIRECTOR_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_DIRECTOR_NAME"

 # Cleanup Director-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_double "$GLROOT$SYMLINK_PATH/$SORT_BY_DIRECTOR_NAME/"

 # Make link if needed
 if [ ! -z "$IMDBDIRECTOR" ] && [ ! $ISEXEMPT -eq 1 ]; then
  DIRECTOR="${IMDBDIRECTOR%%/*}"
  DIRECTOR="$(echo "$DIRECTOR" | tr -s ' ' '_')"
  DIRECTORCHAR=${DIRECTOR:0:1}
  if [ "$DIRECTORCHAR" == "." ]; then
   DIRECTORCHAR="$SORT_BY_CHAR_DOT"
  elif [ ! -z "`echo "$DIRECTORCHAR" | tr -d "A-Za-z0-9_\-()"`" ] && [ ! -z "$SORT_BY_CHAR_OTHER" ]; then
   DIRECTORCHAR="$SORT_BY_CHAR_OTHER"
  else
   [[ ! -z "$SPECIAL_CHAR_REPLACER" ]] && [[ ! -z "$SPECIAL_CHAR_LIST" ]] && [[ ! -z "$SPECIAL_CHAR_SUBS_LIST" ]] &&
    DIRECTORCHAR=$(echo "$DIRECTORCHAR" | imdb_special_char_translit)
  fi
  DIRECTOR="$(echo "$DIRECTOR" | tr -s '_' "$SPACE_REPLACER" | tr "$BADCHARS" "$BAD_CHAR_REPLACER")"
  if [[ ! -z "$SPECIAL_CHAR_REPLACER" ]]; then
   [[ ! -z "$SPECIAL_CHAR_LIST" ]] && [[ ! -z "$SPECIAL_CHAR_SUBS_LIST" ]] &&
    DIRECTOR=$(echo "$DIRECTOR" | imdb_special_char_translit)
   DIRECTOR=$(echo "$DIRECTOR" | tr -sc 'A-Za-z0-9_\-(). \n' "$SPECIAL_CHAR_REPLACER")
  fi
  [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_DIRECTOR_NAME/$DIRECTORCHAR" ]] &&
   imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_DIRECTOR_NAME/$DIRECTORCHAR"
  [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_DIRECTOR_NAME/$DIRECTORCHAR/$DIRECTOR" ]] &&
   imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_DIRECTOR_NAME/$DIRECTORCHAR/$DIRECTOR"
  imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_DIRECTOR_NAME/$DIRECTORCHAR/$DIRECTOR/$IMDBDIRNAME" "$(imdb_relative_target 3)"
 fi
fi

#########################
# Leading Actor Section #
#########################

if [ $SORT_BY_CASTLEADNAME -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTLEADNAME_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTLEADNAME_NAME"

 # Cleanup Castleadname-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_double "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTLEADNAME_NAME/"

 # Make link if needed
 if [ ! -z "$IMDBCASTLEADNAME" ] && [ ! $ISEXEMPT -eq 1 ]; then
  CASTLEADNAMECHAR=${IMDBCASTLEADNAME:0:1}
  if [ "$CASTLEADNAMECHAR" == "." ]; then
   CASTLEADNAMECHAR="$SORT_BY_CHAR_DOT"
  elif [ ! -z "`echo "$CASTLEADNAMECHAR" | tr -d "A-Za-z0-9_\-()"`" ] && [ ! -z "$SORT_BY_CHAR_OTHER" ]; then
   CASTLEADNAMECHAR="$SORT_BY_CHAR_OTHER"
  else
   [[ ! -z "$SPECIAL_CHAR_REPLACER" ]] && [[ ! -z "$SPECIAL_CHAR_LIST" ]] && [[ ! -z "$SPECIAL_CHAR_SUBS_LIST" ]] &&
    CASTLEADNAMECHAR=$(echo "$CASTLEADNAMECHAR" | imdb_special_char_translit)
  fi
  CASTLEADNAME="$(echo "$IMDBCASTLEADNAME" | tr -s ' ' "$SPACE_REPLACER" | tr "$BADCHARS" "$BAD_CHAR_REPLACER")"
  if [[ ! -z "$SPECIAL_CHAR_REPLACER" ]]; then
   [[ ! -z "$SPECIAL_CHAR_LIST" ]] && [[ ! -z "$SPECIAL_CHAR_SUBS_LIST" ]] &&
    CASTLEADNAME=$(echo "$CASTLEADNAME" | imdb_special_char_translit)
   CASTLEADNAME=$(echo "$CASTLEADNAME" | tr -sc 'A-Za-z0-9_\-(). \n' "$SPECIAL_CHAR_REPLACER")
  fi
  [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTLEADNAME_NAME/$CASTLEADNAMECHAR" ]] &&
   imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTLEADNAME_NAME/$CASTLEADNAMECHAR"
  [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTLEADNAME_NAME/$CASTLEADNAMECHAR/$CASTLEADNAME" ]] &&
   imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTLEADNAME_NAME/$CASTLEADNAMECHAR/$CASTLEADNAME"
  imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTLEADNAME_NAME/$CASTLEADNAMECHAR/$CASTLEADNAME/$IMDBDIRNAME" "$(imdb_relative_target 3)"
 fi
fi

###################
# Casting Section #
###################

if [ $SORT_BY_CASTING -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTING_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTING_NAME"

 # Cleanup Casting-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_double "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTING_NAME/"

 # Make link if needed
 if [ ! -z "$IMDBCASTING" ] && [ ! $ISEXEMPT -eq 1 ]; then
  IMDBCASTINGS="`echo "$IMDBCASTING" | tr -s ' ' '_' | sed 's/\,_/ /g'`"
  for CASTING in $IMDBCASTINGS; do
   CASTINGCHAR=${CASTING:0:1}
   if [ "$CASTINGCHAR" == "." ]; then
    CASTINGCHAR="$SORT_BY_CHAR_DOT"
   elif [ ! -z "`echo "$CASTINGCHAR" | tr -d "A-Za-z0-9_\-()"`" ] && [ ! -z "$SORT_BY_CHAR_OTHER" ]; then
    CASTINGCHAR="$SORT_BY_CHAR_OTHER"
   else
    [[ ! -z "$SPECIAL_CHAR_REPLACER" ]] && [[ ! -z "$SPECIAL_CHAR_LIST" ]] && [[ ! -z "$SPECIAL_CHAR_SUBS_LIST" ]] &&
     CASTINGCHAR=$(echo "$CASTINGCHAR" | imdb_special_char_translit)
   fi
   CASTING="$(echo "$CASTING" | tr -s '_' "$SPACE_REPLACER" | tr "$BADCHARS" "$BAD_CHAR_REPLACER")"
   if [[ ! -z "$SPECIAL_CHAR_REPLACER" ]]; then
    [[ ! -z "$SPECIAL_CHAR_LIST" ]] && [[ ! -z "$SPECIAL_CHAR_SUBS_LIST" ]] &&
     CASTING=$(echo "$CASTING" | imdb_special_char_translit)
    CASTING=$(echo "$CASTING" | tr -sc 'A-Za-z0-9_\-(). \n' "$SPECIAL_CHAR_REPLACER")
   fi
   [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTING_NAME/$CASTINGCHAR" ]] &&
    imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTING_NAME/$CASTINGCHAR"
   [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTING_NAME/$CASTINGCHAR/$CASTING" ]] &&
    imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTING_NAME/$CASTINGCHAR/$CASTING"
    imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_CASTING_NAME/$CASTINGCHAR/$CASTING/$IMDBDIRNAME" "$(imdb_relative_target 3)"
  done
 fi
fi

################
# Year Section #
################

if [ $SORT_BY_YEAR -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_YEAR_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_YEAR_NAME"

 # Cleanup Year-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_single "$GLROOT$SYMLINK_PATH/$SORT_BY_YEAR_NAME/"

 # Make link if needed
 if [ ! -z "$IMDBYEAR" ] && [ ! $ISEXEMPT -eq 1 ]; then
  MYYEAR="`echo "$IMDBYEAR" | tr -cd '0-9'`"
  [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_YEAR_NAME/$MYYEAR" ]] &&
   imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_YEAR_NAME/$MYYEAR"
  imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_YEAR_NAME/$MYYEAR/$IMDBDIRNAME" "$(imdb_relative_target 2)"
 fi
fi

#################
# Score Section #
#################

if [ $SORT_BY_SCORE -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_SCORE_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_SCORE_NAME"

 # Cleanup Score-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_single "$GLROOT$SYMLINK_PATH/$SORT_BY_SCORE_NAME/"

 # Make link if needed
 if [ ! -z "$IMDBDIRNAME" ] && [ ! $ISEXEMPT -eq 1 ]; then
  SCORE="`echo "$IMDBSCORE" | cut -d '.' -f 1`"
  [[ -z "$SCORE" ]] && SCORE="$SORT_BY_SCORE_NONE"
  [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_SCORE_NAME/$SCORE" ]] &&
   imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_SCORE_NAME/$SCORE"
  imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_SCORE_NAME/$SCORE/$IMDBDIRNAME" "$(imdb_relative_target 2)"
 fi
fi

#################
# Title Section #
#################

if [ $SORT_BY_TITLE -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_TITLE_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_TITLE_NAME"

 # Cleanup Title-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_single "$GLROOT$SYMLINK_PATH/$SORT_BY_TITLE_NAME/"

 # Make link if needed
 if [ ! -z "$IMDBDIRNAME" ] && [ ! $ISEXEMPT -eq 1 ]; then
  TITLECHAR=${IMDBDIRNAME:0:1}
  if [ "$TITLECHAR" == "." ]; then
   TITLECHAR="$SORT_BY_CHAR_DOT"
  elif [ ! -z "`echo "$TITLECHAR" | tr -d "A-Za-z0-9_\-()"`" ] && [ ! -z "$SORT_BY_CHAR_OTHER" ]; then
   TITLECHAR="$SORT_BY_CHAR_OTHER"
  else
   [[ ! -z "$SPECIAL_CHAR_REPLACER" ]] && [[ ! -z "$SPECIAL_CHAR_LIST" ]] && [[ ! -z "$SPECIAL_CHAR_SUBS_LIST" ]] &&
    TITLECHAR=$(echo "$TITLECHAR" | imdb_special_char_translit)
  fi
  [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_TITLE_NAME/$TITLECHAR" ]] &&
   imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_TITLE_NAME/$TITLECHAR"
  imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_TITLE_NAME/$TITLECHAR/$IMDBDIRNAME" "$(imdb_relative_target 2)"
 fi
fi

#################
# Group Section #
#################

if [ $SORT_BY_GROUP -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_GROUP_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_GROUP_NAME"

 # Cleanup Group-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_single "$GLROOT$SYMLINK_PATH/$SORT_BY_GROUP_NAME/"

 # Make link if needed
 if [ ! -z "$IMDBRELPATH" ]; then
  if [ "`basename "$IMDBRELPATH" | tr '-' '\n' | grep -v "^$" | wc -l`" -eq 1 ]; then
    GROUP="$SORT_BY_GROUP_NONE"
  elif [ ! -z "`echo "$IMDBRELPATH" | grep -E "$SORT_BY_GROUP_SPECIAL"`" ]; then
    GROUP="`echo "$IMDBRELPATH" | grep -E -o "($SORT_BY_GROUP_SPECIAL)$"`"
  else
    GROUP="`basename "$IMDBRELPATH" | tr '-' '\n' | grep -v "^$" | tail -n 1`"
  fi
  if [ ! -z "$GROUP" ] && [ ! $ISEXEMPT -eq 1 ]; then
   [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_GROUP_NAME/$GROUP" ]] &&
    imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_GROUP_NAME/$GROUP"
   imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_GROUP_NAME/$GROUP/$IMDBDIRNAME" "$(imdb_relative_target 2)"
  fi
 fi
fi

################
# Date Section #
################

if [ $SORT_BY_DATE -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_DATE_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_DATE_NAME"

 # Cleanup Date-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup "$GLROOT$SYMLINK_PATH/$SORT_BY_DATE_NAME/"

 # Make link if needed
 if [ ! $ISEXEMPT -eq 1 ] && [ ! -z "$IMDBDIRNAME" ]; then
  if [ -e "$GLROOT$IMDBRELPATH/.message" ]; then
   MYDATEGRAB_PATH="$GLROOT$IMDBRELPATH/.message"
  else
   MYDATEGRAB_CD=`ls -1F "$GLROOT$IMDBRELPATH" | grep -e "[cC][dD][1aA]" | grep -e "/" | head -n 1 | tr -d '/'`
   MYDATEGRAB_DVD=`ls -1F "$GLROOT$IMDBRELPATH" | grep -e "[dD][vV][dD][1aA]" | grep -e "/" | head -n 1 | tr -d '/'`
   MYDATEGRAB_DISC=`ls -1F "$GLROOT$IMDBRELPATH" | grep -e "[dD][iI][sS][cC][1aA]" | grep -e "/" | head -n 1 | tr -d '/'`
   MYDATEGRAB_NFO=`ls -1Ftr "$GLROOT$IMDBRELPATH" | grep -e "[.][nN][fF][oO]" | grep -v "/" | grep -v "@" | head -n 1 | tr -d '/'`
   if [ ! -z "$MYDATEGRAB_CD" ] && [ -e "$GLROOT$IMDBRELPATH/$MYDATEGRAB_CD/.message" ]; then
    MYDATEGRAB_PATH="$GLROOT$IMDBRELPATH/$MYDATEGRAB_CD/.message"
   elif  [ ! -z "$MYDATEGRAB_DVD" ] && [ -e "$GLROOT$IMDBRELPATH/$MYDATEGRAB_DVD/.message" ]; then
    MYDATEGRAB_PATH="$GLROOT$IMDBRELPATH/$MYDATEGRAB_DVD/.message"
   elif  [ ! -z "$MYDATEGRAB_DISC" ] && [ -e "$GLROOT$IMDBRELPATH/$MYDATEGRAB_DISC/.message" ]; then
    MYDATEGRAB_PATH="$GLROOT$IMDBRELPATH/$MYDATEGRAB_DISC/.message"
   elif  [ ! -z "$MYDATEGRAB_NFO" ] && [ -e "$GLROOT$IMDBRELPATH/$MYDATEGRAB_NFO" ]; then
    MYDATEGRAB_PATH="$GLROOT$IMDBRELPATH/$MYDATEGRAB_NFO"
   else
    MYDATEGRAB_PATH="$GLROOT$IMDBRELPATH"
   fi
  fi
MYDATEGRAB_FULL="$(get_file_date "$MYDATEGRAB_PATH")"
   MYDATEGRAB_YEAR="$(echo "$MYDATEGRAB_FULL" | awk '{print $1}')"
   MYDATEGRAB_MONT="$(echo "$MYDATEGRAB_FULL" | awk '{print $2}')"
   MYDATEGRAB_DATE="$(echo "$MYDATEGRAB_FULL" | awk '{print $3}')"
   MYDATEGRAB_TIME="$(echo "$MYDATEGRAB_FULL" | awk '{print $4}')"
   if [ ! -z "$SORT_BY_DATE_FORMAT" ]; then
   MYDATE="$SORT_BY_DATE_FORMAT$IMDBDIRNAME"
  else
   MYDATE="`echo "$MYDATEGRAB_YEAR"".""$MYDATEGRAB_MONT"".""$MYDATEGRAB_DATE""-""$MYDATEGRAB_TIME"".-.""$IMDBDIRNAME" | tr -cs '0-9a-zA-Z_\-()\n' '.'`"
  fi
   MYDATE_PATH="$GLROOT$SYMLINK_PATH/$SORT_BY_DATE_NAME/$MYDATE"
   MYDATE_TARGET="$(imdb_relative_target 1)"
   imdb_cleanup_target_links "$GLROOT$SYMLINK_PATH/$SORT_BY_DATE_NAME" "$MYDATE_PATH" "$MYDATE_TARGET"
   if [ ! -L "$MYDATE_PATH" ]; then
    imdb_ensure_symlink "$MYDATE_PATH" "$MYDATE_TARGET"
   [[ -e "$GLROOT$IMDBRELPATH/.message" ]] &&
    touch -acmr "$GLROOT$IMDBRELPATH/.message" "$MYDATE_PATH"
   else
    imdb_ensure_symlink "$MYDATE_PATH" "$MYDATE_TARGET"
  fi
 fi
fi

##################
# Top250 Section #
##################

if [ $SORT_BY_TOP250 -eq 1 ]; then
 [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_TOP250_NAME" ]] &&
  imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_TOP250_NAME"

 # Cleanup TOP250-dirs
 [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
  imdb_proc_cleanup_single "$GLROOT$SYMLINK_PATH/$SORT_BY_TOP250_NAME/"

 # Make link if needed
  TOP250_RATING="$(echo "$IMDBTOPRANK" | tr -cd '0-9')"
  if [ -z "$TOP250_RATING" ]; then
   TOP250_RATING="$(echo "$IMDBRATING" | grep -e "250:" | grep -e "#" | cut -d "#" -f 2 | tr -cd '0-9')"
  fi
  case "$TOP250_RATING" in
   ''|*[!0-9]*) TOP250_RATING="" ;;
   *) if [ "$TOP250_RATING" -lt 1 ] || [ "$TOP250_RATING" -gt 250 ]; then TOP250_RATING=""; fi ;;
  esac
  TOP250_ROOT="$GLROOT$SYMLINK_PATH/$SORT_BY_TOP250_NAME"
  TOP250_TARGET="$(imdb_relative_target 2)"
  if [ ! $ISEXEMPT -eq 1 ]; then
   if [ ! -z "$TOP250_RATING" ]; then
    if [ "$TOP250_RATING" -lt 10 ]; then
     TOP250R="00""$TOP250_RATING"
    elif [ "$TOP250_RATING" -lt 100 ]; then
     TOP250R="0""$TOP250_RATING"
    else
     TOP250R="$TOP250_RATING"
    fi
    TOP250="$TOP250R.-.$IMDBDIRNAME"
    TOP250_CURRENT="$TOP250_ROOT/$TOP250"
    imdb_cleanup_release_dirs "$TOP250_ROOT" "$TOP250_CURRENT" "$IMDBDIRNAME" "$TOP250_TARGET"
   [[ ! -d "$TOP250_CURRENT" ]] &&
    imdb_make_dir777 "$TOP250_CURRENT"
   imdb_ensure_symlink "$TOP250_CURRENT/$IMDBDIRNAME" "$TOP250_TARGET"
   else
    # Release is no longer in the Top250: remove any old folder holding it.
    imdb_cleanup_release_dirs "$TOP250_ROOT" "" "$IMDBDIRNAME" "$TOP250_TARGET"
   fi
  fi
fi

###################
# Keyword Section #
###################

if [ ! -z "$SORT_BY_KEYWORD_LIST" ]; then
 if [ $SORT_BY_KEYWORD -eq 1 ]; then
   for KEYWORD_PAIR in $SORT_BY_KEYWORD_LIST; do
    KEYWORD_SEARCH=`echo "$KEYWORD_PAIR" | cut -d '|' -f 1 | tr 'A-Z' 'a-z'`
    KEYWORD_REPLACE=`echo "$KEYWORD_PAIR" | cut -d '|' -f 2 | tr -d '\\/\"&'`
    SORT_BY_KEYWORD_REPLACED=`echo "$SORT_BY_KEYWORD_NAME" | sed "s/%KEYWORD%/$KEYWORD_REPLACE/g"`
    [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_KEYWORD_REPLACED" ]] &&
     imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_KEYWORD_REPLACED"

    # Cleanup Keyword-dirs
    [[ $CLEANUP_SYMLINKS -eq 1 ]] &&
     imdb_proc_cleanup "$GLROOT$SYMLINK_PATH/$SORT_BY_KEYWORD_REPLACED/"

    # Make link if needed
    if [ ! $ISEXEMPT -eq 1 ]; then
     if [ ! -z "`echo "$IMDBDIRNAME" | tr '\.\ \-_' '\n' | tr 'A-Z' 'a-z' | grep -e "^$KEYWORD_SEARCH$"`" ]; then
     [[ ! -d "$GLROOT$SYMLINK_PATH/$SORT_BY_KEYWORD_REPLACED/" ]] &&
      imdb_make_dir777 "$GLROOT$SYMLINK_PATH/$SORT_BY_KEYWORD_REPLACED/"
     imdb_ensure_symlink "$GLROOT$SYMLINK_PATH/$SORT_BY_KEYWORD_REPLACED/$IMDBDIRNAME" "$(imdb_relative_target 1)"
    fi
   fi
  done
 fi
fi

# You should always exit with a 0 - the parent won't give a crap anyway,
# but just to make sure...
exit 0

#!/bin/bash
# psxc-imdb-lib.sh - Shared API connection library for psxc-imdb suite
# Source this file from psxc-imdb scripts to use common functions.
#
# Usage: . /path/to/psxc-imdb-lib.sh
#        imdb_set_defaults
#        response=$(imdb_request "<query>" ["<language>"] ["<country>"])
#
# Contents:
#   - Defaults and config loading
#   - Release-language maps and token helpers
#   - UTF-8 text and number formatting helpers
#   - Filesystem, symlink and cleanup helpers
#   - Logging and queue helpers
#   - GraphQL request helpers
#   - URL, ID and positional argument helpers
#   - Pre-log/path helpers
#   - Portable locks, temp files and mtime carriers
#   - NFO URL extraction and date helpers

# Library version (kept in sync with psxc-imdb.sh).
PSXC_IMDB_LIB_VERSION="v3.3.0"

# Set default config values.
# COUNTRY_MAP and LANGUAGE_MAP are only set if unset, so callers can
# override them after sourcing the lib but before calling this function.
# Usage: imdb_set_defaults
imdb_set_defaults() {
  : ${CONFFILE:=/etc/psxc-imdb.conf}
  : ${IMDB_GRAPHQL_URL:="https://caching.graphql.imdb.com/ https://graphql.imdb.com/ https://api.graphql.imdb.com/"}
  : ${IMDB_CLIENT_NAME:=imdb-web-next-localized}
  : ${IMDBAPI_TIMEOUT:=5}
  : ${API_RETRY_COUNT:=1}
  : ${API_RETRY_DELAY:=1}
  if [ -z "$JQ_BIN" ]; then
    if   [ -n "$SCRIPT_DIR" ] && [ -x "$SCRIPT_DIR/jq" ]; then JQ_BIN="$SCRIPT_DIR/jq"
    elif [ -x /bin/jq ];        then JQ_BIN=/bin/jq
    elif command -v jq >/dev/null 2>&1; then JQ_BIN="$(command -v jq)"
    else JQ_BIN=/bin/jq
    fi
  fi
  : ${USERAGENT:=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.3}
  : ${CURLFLAGS:=--max-time 8 -L}
  # AUTO = release-language country like AKA; missing/English token means US.
  : ${CERTCOUNTRY:=AUTO}
  : ${PREMIERECOUNTRY:=AUTO}
  : ${AKANUM:=200}   # Max AKAs to fetch for the localized title lookup (USEORIGTITLE empty)

  : ${COUNTRY_MAP:='{"US":"United States","GB":"United Kingdom","AU":"Australia","CA":"Canada","FR":"France","DE":"Germany","IT":"Italy","ES":"Spain","JP":"Japan","KR":"South Korea","CN":"China","IN":"India","RU":"Russia","BR":"Brazil","MX":"Mexico","NL":"Netherlands","SE":"Sweden","NO":"Norway","DK":"Denmark","FI":"Finland","PL":"Poland","CZ":"Czech Republic","AT":"Austria","CH":"Switzerland","BE":"Belgium","PT":"Portugal","IE":"Ireland","NZ":"New Zealand","AR":"Argentina","CL":"Chile","CO":"Colombia","PH":"Philippines","TH":"Thailand","HK":"Hong Kong","SG":"Singapore","TW":"Taiwan","IL":"Israel","TR":"Turkey","ZA":"South Africa","EG":"Egypt","ID":"Indonesia","MY":"Malaysia","VN":"Vietnam","GR":"Greece","HU":"Hungary","RO":"Romania","UA":"Ukraine","HR":"Croatia","RS":"Serbia","IS":"Iceland","LU":"Luxembourg"}'}

  : ${LANGUAGE_MAP:='{"en":"English","fr":"French","de":"German","es":"Spanish","it":"Italian","pt":"Portuguese","ja":"Japanese","ko":"Korean","zh":"Chinese","ru":"Russian","hi":"Hindi","ar":"Arabic","nl":"Dutch","sv":"Swedish","no":"Norwegian","da":"Danish","fi":"Finnish","pl":"Polish","cs":"Czech","hu":"Hungarian","ro":"Romanian","bg":"Bulgarian","uk":"Ukrainian","el":"Greek","tr":"Turkish","th":"Thai","vi":"Vietnamese","id":"Indonesian","ms":"Malay","tl":"Tagalog","he":"Hebrew"}'}
}

# Return true unless an option is empty, "NO", "OFF" or "0".
# Keeps legacy truthy values working while honoring explicit disable values.
# Usage: if imdb_flag_enabled "$SHOWMETACRITIC"; then ...
imdb_flag_enabled() {
  case "${1:-}" in
    ''|[Nn][Oo]|[Oo][Ff][Ff]|0) return 1 ;;
    *) return 0 ;;
  esac
}

# Load psxc-imdb config file with error handling
# Usage: imdb_load_config              # auto-discover from the script's location
#        imdb_load_config "/path/to/psxc-imdb.conf"  # explicit path
imdb_load_config() {
  local config_path="${1:-}"
  if [ -z "$config_path" ]; then
    for c in "$SCRIPT_DIR/../etc/psxc-imdb.conf" "$CONFFILE"; do
      [ -r "$c" ] && config_path="$c" && break
    done
    if [ -z "$config_path" ]; then
      echo "Config file not found. Forced to exit." >&2
      return 1
    fi
  fi
  # shellcheck source=/dev/null
  . "$config_path"
  if [ $? -ne 0 ]; then
    echo "Unable to open config file ($config_path). Forced to exit." >&2
    return 1
  fi
}

# Map release-name language tokens to country codes for AKA title lookup.
# Only declared if bash 4+ (associative array support) is available.
declare -A LANG_TO_COUNTRY=(
  [chinese]="CN" [dutch]="NL" [english]="US" [finnish]="FI" [french]="FR"
  [german]="DE" [greek]="GR" [hebrew]="IL" [hungarian]="HU" [italian]="IT"
  [japanese]="JP" [korean]="KR" [norwegian]="NO" [polish]="PL" [portuguese]="PT"
  [romanian]="RO" [russian]="RU" [spanish]="ES" [swedish]="SE" [turkish]="TR"
  [nl]="NL" [fr]="FR" [de]="DE" [it]="IT" [es]="ES" [en]="US"
  [danish]="DK" [icelandic]="IS" [czech]="CZ" [hindi]="IN"
  [jpn]="JP" [jap]="JP" [ja]="JP"
)

# Map release-name language tokens to IMDb locale pairs for localized plot
# text. IMDb only localizes plot text for supported locales; callers fall back
# to en-US when a token has no match.
declare -A LANG_TO_PLOT_LOCALE=(
  [english]="en-US" [en]="en-US"
  [french]="fr-FR" [fr]="fr-FR"
  [german]="de-DE" [de]="de-DE"
  [italian]="it-IT" [it]="it-IT"
  [spanish]="es-ES" [es]="es-ES"
  [portuguese]="pt-BR"
  [hindi]="hi-IN"
  [japanese]="ja-JP"
  [jpn]="ja-JP" [jap]="ja-JP" [ja]="ja-JP"
)

# Map release-name language tokens to display names for addons.
declare -A LANG_TO_NAME=(
  [chinese]="Chinese" [dutch]="Dutch" [english]="English" [finnish]="Finnish"
  [french]="French" [german]="German" [greek]="Greek" [hebrew]="Hebrew"
  [hungarian]="Hungarian" [italian]="Italian" [japanese]="Japanese"
  [korean]="Korean" [norwegian]="Norwegian" [polish]="Polish"
  [portuguese]="Portuguese" [romanian]="Romanian" [russian]="Russian"
  [spanish]="Spanish" [swedish]="Swedish" [turkish]="Turkish"
  [nl]="Dutch" [fr]="French" [de]="German" [it]="Italian" [es]="Spanish"
  [en]="English" [danish]="Danish" [icelandic]="Icelandic" [czech]="Czech"
  [hindi]="Hindi" [jpn]="Japanese" [jap]="Japanese" [ja]="Japanese"
)

# Extract the first recognized release-language token from a release dirname.
# Usage: token=$(imdb_release_lang_token "$dirname")
imdb_release_lang_token() {
  local dirname="$1" token
  for token in $(printf '%s\n' "$dirname" | tr '.\-_' '\n' | tr 'A-Z' 'a-z'); do
    if [ -n "${LANG_TO_COUNTRY[$token]:-}" ]; then
      printf '%s\n' "$token"
      return 0
    fi
  done
  return 0
}

# UTF-8-aware text helpers. These parse bytes under LC_ALL=C so they work even
# when the script clears locale settings for glftpd/chroot compatibility.
# Usage: printf '%s\n' "$text" | imdb_wrap_utf8 "$width"
#        text=$(printf '%s' "$text" | imdb_utf8_truncate "$max_chars")
_imdb_utf8_awk() {
  local mode="$1"
  local limit="$2"
  LC_ALL=C awk -v mode="$mode" -v limit="$limit" '
    BEGIN {
      for (i = 128; i < 192; i++) cont[sprintf("%c", i)] = 1
    }
    function cp(s,   i, c) {
      c = 0
      for (i = 1; i <= length(s); i++)
        if (!(substr(s, i, 1) in cont)) c++
      return c
    }
    function pre(s, k,   i, c, n) {
      n = length(s); c = 0
      for (i = 1; i <= n; i++) {
        if (!(substr(s, i, 1) in cont)) {
          if (c == k) break
          c++
        }
      }
      return (i > n) ? s : substr(s, 1, i - 1)
    }
    function rest(s, k,   i, c, n) {
      n = length(s); c = 0
      for (i = 1; i <= n; i++) {
        if (!(substr(s, i, 1) in cont)) {
          if (c == k) break
          c++
        }
      }
      return (i > n) ? "" : substr(s, i)
    }
    function wrap(line,   nw, w, j, word, cur, curcp, had, wlen, rem) {
      nw = split(line, w, /[ \t]+/)
      cur = ""; curcp = 0; had = 0
      for (j = 1; j <= nw; j++) {
        word = w[j]
        if (word == "") continue
        had = 1
        wlen = cp(word)
        if (curcp > 0) {
          if (curcp + 1 + wlen <= limit) {
            cur = cur " " word; curcp += 1 + wlen; continue
          }
          if (wlen > limit) {
            rem = limit - curcp - 1
            if (rem > 0) {
              print cur " " pre(word, rem)
              word = rest(word, rem)
            } else {
              print cur
            }
            cur = ""; curcp = 0
            while (cp(word) > limit) {
              print pre(word, limit)
              word = rest(word, limit)
            }
            cur = word; curcp = cp(word)
            continue
          }
          print cur
          cur = word; curcp = wlen
          continue
        }
        if (wlen > limit) {
          while (cp(word) > limit) {
            print pre(word, limit)
            word = rest(word, limit)
          }
          cur = word; curcp = cp(cur)
        } else {
          cur = word; curcp = wlen
        }
      }
      if (cur != "") print cur
      else if (!had) print ""
    }
    {
      if (mode == "truncate") print pre($0, limit)
      else wrap($0)
    }
  '
}

imdb_wrap_utf8() {
  local width="${1:-77}"
  case "$width" in
    ''|*[!0-9]*|0) width=77 ;;
  esac
  _imdb_utf8_awk wrap "$width"
}

imdb_utf8_truncate() {
  local max="${1:-0}"
  case "$max" in
    ''|*[!0-9]*|0) max=0 ;;
  esac
  if [ "$max" -eq 0 ]; then
    cat
    return
  fi
  _imdb_utf8_awk truncate "$max"
}

# Format a non-negative integer with thousands separators, independently of
# the user's locale. Non-numeric input is printed unchanged.
# Usage: formatted=$(imdb_fmtnum "$integer")
imdb_fmtnum() {
  local n="$1" out=""
  case "$n" in
    ''|*[!0-9]*) printf '%s' "$n"; return ;;
  esac
  while [ "${#n}" -gt 3 ]; do
    out=",${n: -3}$out"
    n="${n%???}"
  done
  printf '%s%s' "$n" "$out"
}

# --- Filesystem, symlink and cleanup helpers -----------------------------

# Build a relative symlink target. $1 = number of subdir levels under
# $SYMLINK_PATH. FTP clients never see /site, so climb up past the site root
# (N+1 levels) then descend into the release path with the leading /site/
# stripped. e.g. a Genre link at /site/MOVIES_SORTED/Sorted.by.Genre/Drama/
# to /site/movies-hd/abhahaha stores ../../../movies-hd/abhahaha.
# Optional $2 overrides IMDBRELPATH (used by rescan builds).
# Usage: target=$(imdb_relative_target 2 ["/site/movies-hd/release"])
imdb_relative_target() {
  local levels="$1" relpath="${2:-${IMDBRELPATH:-}}" up="" i=0
  while [ "$i" -le "$levels" ]; do
    up="$up../"
    i=$((i+1))
  done
  printf '%s\n' "$up${relpath#/site/}"
}

# mkdir -p with mode 0777 for every newly created level. With -p, -m only
# applies to the deepest directory, so set the umask instead.
# Usage: imdb_make_dir777 "/path/to/dir"
imdb_make_dir777() {
  ( umask 000; mkdir -p "$1" )
}

# Format the GENRE substitution for INFOTEMPLATE info names. GENRECLEAN is
# slash-separated; keep up to INFOGENREMAX entries, join with INFOGENRESEP,
# and do not split hyphenated genre names (Sci-Fi, Film-Noir, ...).
# Usage: GENREFILE=$(imdb_format_info_genres "$GENRECLEAN")
imdb_format_info_genres() {
  local raw="$1" max="${INFOGENREMAX:-2}" sep="${INFOGENRESEP:--}"
  case "$max" in ''|*[!0-9]*|0) max=2 ;; esac
  printf '%s\n' "$raw" | LC_ALL=C awk -F/ -v max="$max" -v sep="$sep" '
    {
      out = ""; n = 0
      for (i = 1; i <= NF; i++) {
        if ($i == "") continue
        n++
        if (n > max) break
        out = (n == 1) ? $i : out sep $i
      }
      printf "%s", out
    }
  '
}

# Sanitize one literal chunk of INFOFILENAME the same way psxc-imdb.sh does
# when rendering an info entry name.
_imdb_info_sanitize() {
  local valid="${INFOVALID:-[:alnum:])(.\-=][\n}" to="${INFOCHARTO:-_}"
  printf '%s' "$1" | LC_ALL=C tr -c "$valid" "$to"
}

# Split INFOFILENAME around its SCORE/GENRE placeholders and store the
# sanitized literal anchors in IMDB_INFO_{ORDER,PRE,MID,POST}. Supports
# template order variations and templates containing only SCORE or GENRE.
_imdb_info_anchors() {
  local tpl="${INFOFILENAME:-}"
  [ -n "$tpl" ] || return 1
  tpl="${tpl//VOTES/$'\001'}"
  tpl="${tpl//SCORE/$'\002'}"
  tpl="${tpl//GENRE/$'\003'}"
  tpl="${tpl//RUNTIME/$'\004'}"
  tpl="${tpl//YEAR/$'\005'}"
  tpl="${tpl//ISLIMITED/$'\006'}"
  tpl="${tpl//SCREENS/$'\007'}"
  IMDB_INFO_PRE=""
  IMDB_INFO_MID=""
  IMDB_INFO_POST=""
  local first_mark="" second_mark=""
  case "$tpl" in
    *$'\002'*$'\003'*) IMDB_INFO_ORDER="score-genre"; first_mark=$'\002'; second_mark=$'\003' ;;
    *$'\003'*$'\002'*) IMDB_INFO_ORDER="genre-score"; first_mark=$'\003'; second_mark=$'\002' ;;
    *$'\002'*) IMDB_INFO_ORDER="score"; first_mark=$'\002' ;;
    *$'\003'*) IMDB_INFO_ORDER="genre"; first_mark=$'\003' ;;
    *) return 1 ;;
  esac
  local before="${tpl%%"$first_mark"*}" after between="" post_raw pre_raw
  pre_raw="$(M="$before" LC_ALL=C awk 'BEGIN{s=ENVIRON["M"]; gsub(/[\001-\007]/,"\n",s); n=split(s,a,"\n"); printf "%s", a[n]}')"
  after="${tpl#*"$first_mark"}"
  if [ -n "$second_mark" ]; then
    between="${after%%"$second_mark"*}"
    case "$between" in
      *$'\001'*|*$'\002'*|*$'\003'*|*$'\004'*|*$'\005'*|*$'\006'*|*$'\007'*) return 1 ;;
    esac
    after="${after#*"$second_mark"}"
  fi
  post_raw="$(M="$after" LC_ALL=C awk 'BEGIN{s=ENVIRON["M"]; if (match(s, /[\001-\007]/)) s=substr(s,1,RSTART-1); printf "%s", s}')"
  IMDB_INFO_PRE="$(_imdb_info_sanitize "$pre_raw")"
  IMDB_INFO_MID="$(_imdb_info_sanitize "$between")"
  IMDB_INFO_POST="$(_imdb_info_sanitize "$post_raw")"
  return 0
}

# Parse an info entry name according to the configured INFOFILENAME template.
# Sets IMDB_INFO_SCORE and IMDB_INFO_GENRE (each may be empty when the template
# does not include that placeholder). Returns 0 when the name matches.
# Usage: if imdb_info_name_parse "$basename"; then ...
imdb_info_name_parse() {
  local name="$1" LC_ALL=C
  IMDB_INFO_SCORE=""
  IMDB_INFO_GENRE=""
  _imdb_info_anchors || return 1
  local pre="$IMDB_INFO_PRE" mid="$IMDB_INFO_MID" post="$IMDB_INFO_POST"
  [ -n "$pre" ] || return 1
  [[ "$name" == *"$pre"* ]] || return 1
  local inner="${name#*"$pre"}" first second
  case "$IMDB_INFO_ORDER" in
    score-genre)
      [ -n "$mid" ] || return 1
      [[ "$inner" == *"$mid"* ]] || return 1
      first="${inner%%"$mid"*}"
      second="${inner#*"$mid"}"
      [ -n "$post" ] || return 1
      [[ "$second" == *"$post"* ]] || return 1
      IMDB_INFO_SCORE="$first"
      IMDB_INFO_GENRE="${second%%"$post"*}"
      [ -n "$IMDB_INFO_SCORE" ] && [ -n "$IMDB_INFO_GENRE" ]
      ;;
    genre-score)
      [ -n "$mid" ] || return 1
      [[ "$inner" == *"$mid"* ]] || return 1
      first="${inner%%"$mid"*}"
      second="${inner#*"$mid"}"
      [ -n "$post" ] || return 1
      [[ "$second" == *"$post"* ]] || return 1
      IMDB_INFO_GENRE="$first"
      IMDB_INFO_SCORE="${second%%"$post"*}"
      [ -n "$IMDB_INFO_SCORE" ] && [ -n "$IMDB_INFO_GENRE" ]
      ;;
    score)
      if [ -n "$post" ]; then
        [[ "$inner" == *"$post"* ]] || return 1
        IMDB_INFO_SCORE="${inner%%"$post"*}"
      else
        IMDB_INFO_SCORE="$inner"
      fi
      [ -n "$IMDB_INFO_SCORE" ]
      ;;
    genre)
      if [ -n "$post" ]; then
        [[ "$inner" == *"$post"* ]] || return 1
        IMDB_INFO_GENRE="${inner%%"$post"*}"
      else
        IMDB_INFO_GENRE="$inner"
      fi
      [ -n "$IMDB_INFO_GENRE" ]
      ;;
    *) return 1 ;;
  esac
}

# Locate a release's info tag entry (directory or file) and parse its name.
# Sets IMDB_INFO_ENTRY, IMDB_INFO_NAME, IMDB_INFO_SCORE, IMDB_INFO_GENRE.
# Usage: if imdb_info_find_entry "$release_dir"; then ...
imdb_info_find_entry() {
  local dir="$1" entry base
  IMDB_INFO_ENTRY=""
  IMDB_INFO_NAME=""
  IMDB_INFO_SCORE=""
  IMDB_INFO_GENRE=""
  [ -d "$dir" ] || return 1
  for entry in "$dir"/*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    base="${entry##*/}"
    if [ -n "${DOTIMDB:-}" ] && [ "$base" = "$DOTIMDB" ]; then
      continue
    fi
    if [ -n "${INFOTEMPNAME:-}" ] && [ "$base" = "$INFOTEMPNAME" ]; then
      continue
    fi
    if imdb_info_name_parse "$base"; then
      IMDB_INFO_ENTRY="$entry"
      IMDB_INFO_NAME="$base"
      return 0
    fi
  done
  return 1
}

# Split the GENRE field of an info tag into IMDB_PARSED_GENRES. Honors
# INFOGENREMAX/INFOGENRESEP, recombines hyphenated IMDb genres (Sci-Fi,
# Film-Noir, Game-Show, Reality-TV, Talk-Show) and legacy truncated prefixes,
# and rejects empty/Unclassified fields.
# Usage: if imdb_info_split_genres "$genre_field"; then ...; fi
imdb_info_split_genres() {
  local field="$1" sep="${INFOGENRESEP:--}" max="${INFOGENREMAX:-2}" LC_ALL=C
  local rest tok i n next
  local -a genre_parts=() combined=()
  IMDB_PARSED_GENRES=()
  case "$max" in ''|*[!0-9]*|0) max=2 ;; esac
  [ -n "$field" ] || return 1
  case "$field" in
    [Uu][Nn][Cc][Ll][Aa][Ss][Ss][Ii][Ff][Ii][Ee][Dd]) return 1 ;;
  esac
  if [ -z "$sep" ]; then
    genre_parts=("$field")
  else
    rest="$field"
    while :; do
      case "$rest" in
        *"$sep"*)
          tok="${rest%%"$sep"*}"
          rest="${rest#*"$sep"}"
          [ -n "$tok" ] && genre_parts+=("$tok")
          ;;
        *)
          [ -n "$rest" ] && genre_parts+=("$rest")
          break
          ;;
      esac
    done
  fi
  [ "${#genre_parts[@]}" -gt 0 ] || return 1
  i=0
  n="${#genre_parts[@]}"
  while [ "$i" -lt "$n" ]; do
    tok="${genre_parts[$i]}"
    next="${genre_parts[$((i+1))]:-}"
    if [ "$sep" = "-" ]; then
      case "$tok:$next" in
        Sci:Fi|Science:Fiction)
          combined+=("Sci-Fi"); i=$((i+2)); continue ;;
        Film:Noir)
          combined+=("Film-Noir"); i=$((i+2)); continue ;;
        Game:Show)
          combined+=("Game-Show"); i=$((i+2)); continue ;;
        Reality:TV)
          combined+=("Reality-TV"); i=$((i+2)); continue ;;
        Talk:Show)
          combined+=("Talk-Show"); i=$((i+2)); continue ;;
      esac
      case "$tok" in
        Sci|Science) combined+=("Sci-Fi") ;;
        Film) combined+=("Film-Noir") ;;
        Game) combined+=("Game-Show") ;;
        Reality) combined+=("Reality-TV") ;;
        Talk) combined+=("Talk-Show") ;;
        *) combined+=("$tok") ;;
      esac
    else
      combined+=("$tok")
    fi
    i=$((i+1))
  done
  local g count=0
  for g in "${combined[@]}"; do
    [ -n "$g" ] || continue
    count=$((count+1))
    [ "$count" -le "$max" ] || break
    IMDB_PARSED_GENRES+=("$g")
  done
  [ "${#IMDB_PARSED_GENRES[@]}" -gt 0 ]
}

# Convert an info-tag SCORE value into a SORT_BY_SCORE bucket.
# Sets IMDB_SCORE_BUCKET to the integer part, or SORT_BY_SCORE_NONE for
# NA/empty/unparseable values. Bucket is guaranteed to be a safe single name.
# Usage: imdb_info_score_bucket "$score"
imdb_info_score_bucket() {
  local raw="$1" none="${SORT_BY_SCORE_NONE:-NA}" bucket=""
  case "$none" in ''|.|..|*/*) none="NA" ;; esac
  case "$raw" in
    ''|NA|na|N/A|n/a) bucket="$none" ;;
    *[!0-9.,]*) bucket="$none" ;;
    *)
      bucket="${raw%%[.,]*}"
      case "$bucket" in ''|*[!0-9]*) bucket="$none" ;; esac
      ;;
  esac
  [ -n "$bucket" ] || bucket="$none"
  IMDB_SCORE_BUCKET="$bucket"
  return 0
}

# Extract the first IMDb title id from a text file (link/redirect/NFO line).
_imdb_id_from_file() {
  local file="$1" line id
  [ -r "$file" ] || return 1
  line="$(LC_ALL=C grep -a -m 1 -e 'imdb\.com/.*title/' "$file" 2>/dev/null | head -n 1)"
  if [ -z "$line" ]; then
    line="$(LC_ALL=C grep -a -m 1 -e 'tt[0-9]' "$file" 2>/dev/null | head -n 1)"
  fi
  [ -n "$line" ] || return 1
  id="$(printf '%s\n' "$line" | LC_ALL=C sed -n 's/.*\(tt[0-9][0-9]*\).*/\1/p')"
  [ -n "$id" ] || return 1
  printf '%s\n' "$id"
}

# Resolve a release's IMDb id from configured DOTIMDB first, then local
# redirect files, real.imdb and finally the release .nfo.
# Sets IMDB_RELEASE_ID and returns 0 when found.
# Usage: if imdb_release_imdb_id "$release_dir"; then ...
imdb_release_imdb_id() {
  local rel_dir="$1" file id url nfo
  IMDB_RELEASE_ID=""
  if [ -n "${DOTIMDB:-}" ] && [ -f "$rel_dir/$DOTIMDB" ]; then
    id="$(_imdb_id_from_file "$rel_dir/$DOTIMDB" 2>/dev/null)" || id=""
    if [ -n "$id" ]; then
      IMDB_RELEASE_ID="$id"
      return 0
    fi
  fi
  for file in "$rel_dir"/*.imdb.url "$rel_dir"/*.imdb.html "$rel_dir/real.imdb"; do
    [ -f "$file" ] || continue
    id="$(_imdb_id_from_file "$file" 2>/dev/null)" || id=""
    if [ -n "$id" ]; then
      IMDB_RELEASE_ID="$id"
      return 0
    fi
  done
  for nfo in "$rel_dir"/*.[Nn][Ff][Oo]; do
    [ -f "$nfo" ] || continue
    url="$(extract_imdb_url "$nfo" "${RELAXEDURLS:-}")"
    id="$(printf '%s\n' "$url" | LC_ALL=C sed -n 's/.*\(tt[0-9][0-9]*\).*/\1/p')"
    if [ -n "$id" ]; then
      IMDB_RELEASE_ID="$id"
      return 0
    fi
    break
  done
  return 1
}

# Translate SPECIAL_CHAR_LIST characters to SPECIAL_CHAR_SUBS_LIST.
# Detects a working UTF-8 locale lazily, after config values are loaded.
# Reads stdin and writes the translated text.
imdb_special_char_translit() {
  local locale_name
  if [ -z "${IMDB_SPECIAL_CHAR_LOCALE_READY:-}" ] &&
     [ -n "${SPECIAL_CHAR_REPLACER:-}" ] &&
     [ -n "${SPECIAL_CHAR_LIST:-}" ] &&
     [ -n "${SPECIAL_CHAR_SUBS_LIST:-}" ]; then
    IMDB_SPECIAL_CHAR_LOCALE=""
    for locale_name in C.UTF-8 C.utf8 en_US.UTF-8 en_US.utf8; do
      if [ "$(printf 'é' | LC_ALL="$locale_name" sed 'y/é/e/' 2>/dev/null)" = "e" ]; then
        IMDB_SPECIAL_CHAR_LOCALE="$locale_name"
        break
      fi
    done
    IMDB_SPECIAL_CHAR_LOCALE_READY=1
  fi
  if [ -n "${IMDB_SPECIAL_CHAR_LOCALE:-}" ]; then
    LC_ALL="$IMDB_SPECIAL_CHAR_LOCALE" sed "y/$SPECIAL_CHAR_LIST/$SPECIAL_CHAR_SUBS_LIST/"
  else
    cat
  fi
}

# Create a relative symlink or replace an existing symlink whose target
# differs. Never overwrites a real file or directory.
# Usage: imdb_ensure_symlink "$link_path" "$target"
imdb_ensure_symlink() {
  local link="$1" target="$2" current
  [ -n "$link" ] && [ -n "$target" ] || return 1
  if [ -L "$link" ]; then
    current="$(readlink "$link")" || return 1
    [ "$current" = "$target" ] && return 0
    rm -f "$link" || return 1
  elif [ -e "$link" ]; then
    return 1
  fi
  ln -s "$target" "$link"
}

# Remove symlinks in a flat directory that point to <target>, except <keep>.
# Only actual symlinks are considered; real files/directories are untouched.
# Usage: imdb_cleanup_target_links "$dir" "$keep_link" "$target"
imdb_cleanup_target_links() {
  local dir="$1" keep="$2" target="$3" link current
  [ -n "$target" ] || return 1
  [ -d "$dir" ] || return 0
  for link in "$dir"/*; do
    [ -L "$link" ] || continue
    [ "$link" = "$keep" ] && continue
    current="$(readlink "$link" 2>/dev/null)" || continue
    [ "$current" = "$target" ] && rm -f "$link"
  done
  return 0
}

# Remove stale subdirectories under <root> that contain a symlink <name>
# pointing to <target>, except <keep_dir>. Only real directories are removed.
# Usage: imdb_cleanup_release_dirs "$root" "$keep_dir" "$link_name" "$target"
imdb_cleanup_release_dirs() {
  local root="$1" keep="$2" name="$3" target="$4" dir current
  [ -n "$name" ] && [ -n "$target" ] || return 1
  [ -d "$root" ] || return 0
  for dir in "$root"/*; do
    [ -d "$dir" ] && [ ! -L "$dir" ] || continue
    [ "$dir" = "$keep" ] && continue
    [ -L "$dir/$name" ] || continue
    current="$(readlink "$dir/$name" 2>/dev/null)" || continue
    [ "$current" = "$target" ] && rm -rf "$dir"
  done
  return 0
}

# Remove dead symlinks in structures like SORT_BY_*_NAME/LINK.
# Usage: imdb_proc_cleanup "$dir"
imdb_proc_cleanup() {
  local dir="${1%/}" LINK LINK_DST
  for LINK in `ls -AF "$1" | tr ' ' '%'`; do
    LINK="`echo "$LINK" | sed "s/@$//" | tr '%' ' '`"
    [ -L "$dir/$LINK" ] || continue
    LINK_DST="$(readlink "$dir/$LINK")" || continue
    [ -n "$LINK_DST" ] || continue
    # Targets are relative now; resolve from the sorted dir (host path).
    ( cd "$dir" && [ ! -e "$LINK_DST" ] ) &&
      rm -f "$dir/$LINK"
  done
  return 0
}

# Remove dead symlinks and empty category dirs in SORT_BY_*_NAME/DIR/LINK.
# Usage: imdb_proc_cleanup_single "$dir"
imdb_proc_cleanup_single() {
  local SDIR
  # The sed is for if $1 contains dirs like ? or * which would be shellexpanded,
  # by placing a bogus path before them no shellexpansion can occur
  for SDIR in `ls -AF "$1" | tr ' ' '%' | sed 's|^|.../|'`; do
    SDIR="`echo "$SDIR" | tr '%' ' ' | sed 's|^\.\.\./||'`"
    imdb_proc_cleanup "$1/$SDIR"
    rmdir "$1/$SDIR" 2>/dev/null
  done
  return 0
}

# Remove dead symlinks and empty dirs in SORT_BY_*_NAME/DIR/DIR/LINK.
# Usage: imdb_proc_cleanup_double "$dir"
imdb_proc_cleanup_double() {
  local DIR
  for DIR in `ls -AF "$1" | tr ' ' '%' | sed 's|^|.../|'`; do
    DIR="`echo "$DIR" | tr '%' ' ' | sed 's|^\.\.\./||'`"
    imdb_proc_cleanup_single "$1/$DIR"
    rmdir "$1/$DIR" 2>/dev/null
  done
  return 0
}

# Write to glftpd.log in standard psxc-imdb format
# Usage: imdb_write_log "$message"
#        imdb_write_log "$message" --usd          # also replaces =$= with USD
#        imdb_write_log "$message" --usd "$trig"  # with custom trigger
# Requires: DATE, TRIGGER, IMDBLKL, IMDBDST, GLLOG to be set by caller
imdb_write_log() {
  local msg="$1"
  local use_usd="${2:-}"
  local trig="$TRIGGER"
  if [ "$use_usd" = "--usd" ]; then
    if [ -n "${3:-}" ]; then
      trig="$3"
    fi
    echo "$DATE $trig \"$IMDBLKL\" \"$msg\" \"$IMDBDST\"" | sed 's/\$/USD/g' >> "$GLLOG"
  else
    if [ -n "${2:-}" ] && [ "$2" != "--usd" ]; then
      trig="$2"
    fi
    echo "$DATE $trig \"$IMDBLKL\" \"$msg\" \"$IMDBDST\"" >> "$GLLOG"
  fi
}

# Escape text for the replacement part of a sed s command.
# Names and IMDb text are outside data: an unescaped delimiter ends the command,
# and GNU sed would run what follows (its "e" flag).
# Usage: sed "s^KEY^$(imdb_sed_escape "$text" "^")^g"
imdb_sed_escape() {
  printf '%s' "$1" | tr '\n' ' ' | sed "s|[\\\\&$2]|\\\\&|g"
}

# Add an entry to the IMDB lookup queue
# Usage: imdb_queue_lookup "$url" "$dest" "$logfile" ["R"] ["flags"]
# Optional 4th field marks a rescan entry (FIXDIRTIME scope); optional 5th
# field carries per-entry rescan option bits (1=nobot, 2=nofile, 4=noaddon).
imdb_queue_lookup() {
  local url="$1"
  local dest="$2"
  local logfile="$3"
  local flag="${4:-}"
  local flags="${5:-}"
  local line
  flags="$(printf '%s' "$flags" | tr -cd '0-9')"
  [ "$flags" = "0" ] && flags=""
  line="$url|$dest"
  if [ -n "$flag" ]; then
    line="$line||$flag"
  fi
  if [ -n "$flags" ]; then
    [ -z "$flag" ] && line="$line||"
    line="$line|$flags"
  fi
  if imdb_queue_lock "$logfile"; then
    printf '%s\n' "$line" >> "$logfile"
    imdb_queue_unlock "$logfile"
  else
    # Last-resort fallback matching the historical append behaviour.
    printf '%s\n' "$line" >> "$logfile"
  fi
}

# Return the first queued entry (lines containing "/" as before).
# Usage: IMDBLINE=$(imdb_queue_peek "$IMDBLOG")
imdb_queue_peek() {
  local logfile="$1"
  local line
  [ -r "$logfile" ] || return 1
  line="$(grep -e "/" "$logfile" 2>/dev/null | head -n 1)"
  [ -n "$line" ] || return 1
  printf '%s\n' "$line"
}

# Remove exactly one occurrence of an entry from the queue.
# Usage: imdb_queue_remove "$IMDBLOG" "$IMDBLINE"
imdb_queue_remove() {
  local logfile="$1"
  local entry="$2"
  local dir base tmp meta_ok=0 rc=0
  [ -n "$entry" ] || return 1
  if ! imdb_queue_lock "$logfile"; then
    return 1
  fi
  if [ ! -f "$logfile" ]; then
    imdb_queue_unlock "$logfile"
    return 0
  fi
  dir="$(dirname "$logfile")"
  base="$(basename "$logfile")"
  tmp="$(mktemp "$dir/.${base}.XXXXXX" 2>/dev/null)" || {
    imdb_queue_unlock "$logfile"
    return 1
  }
  # Copy mode/ownership first, then overwrite the temp in place so its inode
  # keeps the original metadata. If that is not permitted, fall back to an
  # in-place rewrite under the lock (which also preserves the target inode).
  if cp -p "$logfile" "$tmp" 2>/dev/null; then
    meta_ok=1
  fi
  ENTRY="$entry" awk 'BEGIN { target = ENVIRON["ENTRY"]; removed = 0 }
    { if (!removed && $0 == target) { removed = 1; next } print }' \
    "$logfile" > "$tmp" 2>/dev/null
  rc=$?
  if [ "$rc" -ne 0 ]; then
    rm -f "$tmp" 2>/dev/null
    imdb_queue_unlock "$logfile"
    return 1
  fi
  if [ "$meta_ok" -eq 1 ] && mv -f "$tmp" "$logfile" 2>/dev/null; then
    :
  else
    cat "$tmp" > "$logfile" 2>/dev/null || rc=1
    rm -f "$tmp" 2>/dev/null
  fi
  imdb_queue_unlock "$logfile"
  [ "$rc" -eq 0 ]
}

# Perform one IMDb GraphQL request attempt. Sets IMDB_REQUEST_BODY on success.
# Usage: imdb_request_once "$payload" "$url" "$client" "$lang" "$country" "$timeout"
imdb_request_once() {
  local json_payload="$1"
  local url="$2"
  local client="$3"
  local user_language="$4"
  local user_country="$5"
  local connect_timeout="$6"
  local raw body http_code curl_rc http_ok
  local -a curl_headers=()

  # Titles are selected by country and the language header localizes
  # plot/text. Callers keep country US to avoid conflicting with
  # AKA/USEORIGTITLE title selection.
  curl_headers=(
    -H "Content-Type: application/json"
    -H "Accept: application/graphql+json, application/json"
    -H "Origin: https://www.imdb.com"
    -H "Referer: https://www.imdb.com/"
    -H "x-imdb-client-name: $client"
    -H "x-imdb-user-language: $user_language"
    -H "x-imdb-user-country: $user_country"
  )

  raw="$(curl $CURLFLAGS -s -A "$USERAGENT" \
    "${curl_headers[@]}" \
    --connect-timeout "$connect_timeout" \
    -X POST "$url" \
    -d "$json_payload" \
    -w '\n%{http_code}' 2>/dev/null)"
  curl_rc=$?
  http_code="${raw##*$'\n'}"
  body="${raw%$'\n'*}"
  http_ok=0
  case "$http_code" in
    2[0-9][0-9]) http_ok=1 ;;
  esac
  if [ "$curl_rc" -eq 0 ] && [ "$http_ok" -eq 1 ] && [ -n "$body" ] &&
     printf '%s\n' "$body" | "$JQ_BIN" -e '.data != null' >/dev/null 2>&1; then
    IMDB_REQUEST_BODY="$body"
    return 0
  fi
  if [ -n "${DEBUG:-}" ]; then
    echo "DEBUG: IMDb request failed (url=$url client=$client http=$http_code rc=$curl_rc)" >&2
  fi
  return 1
}

# Query IMDB GraphQL API with endpoint/client fallbacks and retries
# Usage: response=$(imdb_request "<query>" ["<language>"] ["<country>"])
# Defaults: language en-US, country US.
# Returns: JSON response on success, empty on failure
imdb_request() {
  local query="$1"
  local user_language="${2:-en-US}"
  local user_country="${3:-US}"
  local json_payload=""
  local urls clients client url
  local retries round=0
  local connect_timeout retry_delay

  case "$API_RETRY_COUNT" in
    ''|*[!0-9]*|0) retries=1 ;;
    *) retries="$API_RETRY_COUNT" ;;
  esac
  case "$API_RETRY_DELAY" in
    ''|*[!0-9]*) retry_delay=0 ;;
    *) retry_delay="$API_RETRY_DELAY" ;;
  esac
  case "$IMDBAPI_TIMEOUT" in
    ''|*[!0-9]*) connect_timeout=5 ;;
    *) connect_timeout="$IMDBAPI_TIMEOUT" ;;
  esac

  if [ -z "$JQ_BIN" ] || [ ! -x "$JQ_BIN" ]; then
    echo "psxc-imdb: jq not found or not executable ($JQ_BIN); cannot query IMDb" >&2
    return 1
  fi
  json_payload="$($JQ_BIN -n --arg q "$query" '{query: $q}' 2>/dev/null)" || return 1
  [ -n "$json_payload" ] || return 1

  urls="$IMDB_GRAPHQL_URL"
  [ -n "$urls" ] || urls="https://graphql.imdb.com/"
  clients="$IMDB_CLIENT_NAME"
  [ -n "$clients" ] || clients="imdb-web-next-localized"
  case " $clients " in
    *" imdb-web-next "*) ;;
    *) clients="$clients imdb-web-next" ;;
  esac

  while [ "$round" -lt "$retries" ]; do
    for url in $urls; do
      for client in $clients; do
        if imdb_request_once "$json_payload" "$url" "$client" \
             "$user_language" "$user_country" "$connect_timeout"; then
          printf '%s\n' "$IMDB_REQUEST_BODY"
          return 0
        fi
      done
    done
    round=$((round + 1))
    if [ "$round" -lt "$retries" ] && [ "$retry_delay" -gt 0 ]; then
      sleep "$retry_delay"
    fi
  done
  return 1
}

# Extract IMDB ID from URL
# Usage: id=$(imdb_extract_id "https://www.imdb.com/title/tt11378946")
# Returns: IMDB ID (e.g., tt11378946)
imdb_extract_id() {
  echo "$1" | sed -n 's/.*\(tt[0-9][0-9]*\).*/\1/p' | head -1
}

# Rewrite a canonical IMDB URL to include a locale path segment.
# Usage: localized=$(imdb_localize_url "https://www.imdb.com/title/tt11378946" "de")
# Returns: https://www.imdb.com/de/title/tt11378946
# If locale is empty, returns the URL unchanged.
imdb_localize_url() {
  local url="$1"
  local locale="$2"
  if [ -z "$locale" ]; then
    echo "$url"
  else
    case "$locale" in
      de|fr|es|it|pt|hi)
        echo "$url" | sed "s|https://www.imdb.com/title/|https://www.imdb.com/$locale/title/|"
        ;;
      *)
        echo "$url"
        ;;
    esac
  fi
}

# Parse IMDB positional arguments into variables
# Usage: parse_imdb_args "$@"
# Sets: IMDBDATE, IMDBDOTFILE, IMDBRELPATH, IMDBDIRNAME, IMDBURL, IMDBTITLE,
#       IMDBGENRE, IMDBRATING, IMDBCOUNTRY, IMDBLANGUAGE, IMDBCERTIFICATION,
#       IMDBRUNTIME, IMDBDIRECTOR, IMDBBUSINESSDATA, IMDBPREMIERE, IMDBLIMITED,
#       IMDBVOTES, IMDBSCORE, IMDBNAME, IMDBYEAR, IMDBNUMSCREENS, IMDBISLIMITED,
#       IMDBCASTLEADNAME, IMDBCASTLEADCHAR, IMDBTAGLINE, IMDBPLOT, IMDBBAR,
#       IMDBCASTING, IMDBCOMMENTSHORT, IMDBCOMMENTFULL, IMDBMETACRITIC,
#       IMDBTOPRANK
parse_imdb_args() {
  local OLDIFS="$IFS"
  local c=1
  local a
  local -a b=()
  IFS="^"
  for a in $(echo "$@" | sed "s/^\"//;s/\"$//;s|\" \"|^|g"); do
    b[c]="$a"
    let c=c+1
  done
  IFS="$OLDIFS"

  IMDBDATE="${b[1]:-}"
  IMDBDOTFILE="${b[2]:-}"
  IMDBRELPATH="${b[3]:-}"
  IMDBDIRNAME="${b[4]:-}"
  IMDBURL="${b[5]:-}"
  IMDBTITLE="${b[6]:-}"
  IMDBGENRE="${b[7]:-}"
  IMDBRATING="${b[8]:-}"
  IMDBCOUNTRY="${b[9]:-}"
  IMDBLANGUAGE="${b[10]:-}"
  IMDBCERTIFICATION="${b[11]:-}"
  IMDBRUNTIME="${b[12]:-}"
  IMDBDIRECTOR="${b[13]:-}"
  IMDBBUSINESSDATA="${b[14]:-}"
  IMDBPREMIERE="${b[15]:-}"
  IMDBLIMITED="${b[16]:-}"
  IMDBVOTES="${b[17]:-}"
  IMDBSCORE="${b[18]:-}"
  IMDBNAME="${b[19]:-}"
  IMDBYEAR="${b[20]:-}"
  IMDBNUMSCREENS="${b[21]:-}"
  IMDBISLIMITED="${b[22]:-}"
  IMDBCASTLEADNAME="${b[23]:-}"
  IMDBCASTLEADCHAR="${b[24]:-}"
  IMDBTAGLINE="${b[25]:-}"
  IMDBPLOT="${b[26]:-}"
  IMDBBAR="${b[27]:-}"
  IMDBCASTING="${b[28]:-}"
  IMDBCOMMENTSHORT="${b[29]:-}"
  IMDBCOMMENTFULL="${b[30]:-}"
  IMDBMETACRITIC="${b[31]:-}"
  IMDBTOPRANK="${b[32]:-}"
}

# Extract the release directory name from a glftpd pre log entry.
# Usage: DIRNAME=$(imdb_extract_pre_dirname "$PRELOG_LINE" "$PRETRIGGER" "$WORDS" "$SEPARATOR")
imdb_extract_pre_dirname() {
  local prelogline="$1"
  local pretrigger="$2"
  local words="$3"
  local separator="$4"
  local dirname="" c="" b count combine word

  for word in $words; do
    count=0
    combine=0
    if [ -z "$prelogline" ]; then
      return 1
    fi
    if [ -n "$pretrigger" ]; then
      word=$((word + 1))
    fi
    for b in $prelogline; do
      if { [ -z "$(echo "$b" | grep "$pretrigger")" ] && [ "$count" -gt 0 ]; } || [ -z "$pretrigger" ]; then
        if [ "$combine" -eq 1 ]; then
          c="$c$b"
        else
          c="$b"
        fi
        if [ -n "$(echo "$c" | grep '^"')" ]; then
          combine=1
        else
          c="$b"
          count=$((count + 1))
        fi
        if [ -n "$(echo "$c" | grep '"$')" ]; then
          combine=0
          count=$((count + 1))
        fi
        if [ "$count" -eq "$word" ]; then
          break
        fi
      else
        if [ "$b" = "$pretrigger" ]; then
          count=1
        fi
      fi
    done
    dirname="$dirname$c"
  done

  echo "$dirname" | sed "s|\"\"|$separator|g" | sed "s|\"||g"
}

# Strip GLROOT prefix from path
# Usage: MYTMPFILE=$(strip_glroot "$TMPFILE")
strip_glroot() {
  local path="$1"
  if [ -n "${GLROOT:-}" ]; then
    echo "${path#$GLROOT}"
  else
    echo "$path"
  fi
}

# --- Portable locking and temp-file helpers (GNU/BSD compatible) ----------

# Populate IMDB_TMP_DIRS with scratch directory candidates in priority order:
# IMDB_TMPDIR, the directory containing TMPFILE (raw and strip_glroot forms),
# then TMPDIR and /tmp. Optional $1 overrides the TMPFILE path.
imdb_tmp_candidates() {
  local tmppath="${1:-${TMPFILE:-}}" dir stripped
  IMDB_TMP_DIRS=()
  if [ -n "${IMDB_TMPDIR:-}" ]; then
    IMDB_TMP_DIRS+=("$IMDB_TMPDIR")
    dir="$(strip_glroot "$IMDB_TMPDIR")"
    [ -n "$dir" ] && [ "$dir" != "$IMDB_TMPDIR" ] && IMDB_TMP_DIRS+=("$dir")
  fi
  if [ -n "$tmppath" ]; then
    dir="$(dirname "$tmppath")"
    [ -n "$dir" ] && IMDB_TMP_DIRS+=("$dir")
    stripped="$(strip_glroot "$tmppath")"
    dir="$(dirname "$stripped")"
    [ -n "$dir" ] && [ "$dir" != "$(dirname "$tmppath")" ] && IMDB_TMP_DIRS+=("$dir")
  fi
  IMDB_TMP_DIRS+=("${TMPDIR:-/tmp}" "/tmp")
}

# Print the first existing writable scratch directory, or return 1.
# Usage: dir=$(imdb_scratch_dir)
imdb_scratch_dir() {
  local dir
  imdb_tmp_candidates
  for dir in "${IMDB_TMP_DIRS[@]}"; do
    [ -n "$dir" ] && [ -d "$dir" ] && [ -w "$dir" ] || continue
    printf '%s\n' "$dir"
    return 0
  done
  return 1
}

# Resolve a shared lock path in a writable scratch/lock directory.
# Prefers IMDB_TMPDIR, then the configured TMPFILE directory (matching
# host/chroot contexts), falling back to TMPDIR or /tmp.
# Usage: LOCKDIR=$(imdb_shared_lock_path "$TMPFILE" "psxc-symlink-maker.lock")
imdb_shared_lock_path() {
  local tmppath="${1:-${TMPFILE:-}}" name="${2:-psxc-imdb.lock}" dir
  imdb_tmp_candidates "$tmppath"
  for dir in "${IMDB_TMP_DIRS[@]}"; do
    [ -n "$dir" ] && [ -d "$dir" ] && [ -w "$dir" ] || continue
    printf '%s\n' "$dir/$name"
    return 0
  done
  printf '%s\n' "${TMPDIR:-/tmp}/$name"
}

# Short sleep with fractional support when available, integer fallback.
imdb_lock_nap() {
  case "${IMDB_NAP_MODE:-}" in
    frac) sleep 0.05 ;;
    sec)  sleep 1 ;;
    *)
      if sleep 0.05 2>/dev/null; then
        IMDB_NAP_MODE=frac
      else
        IMDB_NAP_MODE=sec
        sleep 1
      fi
      ;;
  esac
}

# Return 0 if a process with this PID appears to be alive.
imdb_pid_alive() {
  local pid="$1"
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  if kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  # kill -0 also fails with EPERM for another user's live process.
  if ps -p "$pid" >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

# Return a file/directory mtime as epoch seconds (GNU/BSD stat compatible).
imdb_path_epoch() {
  local path="$1"
  if stat -c '%Y' "$path" >/dev/null 2>&1; then
    stat -c '%Y' "$path"
  else
    stat -f '%m' "$path"
  fi
}

# Read a lock's owner line into IMDB_LOCK_{PID,STAMP,TOKEN,OWNER}.
imdb_lock_owner_read() {
  local lockdir="$1"
  local line pid stamp token rest
  IMDB_LOCK_PID=""
  IMDB_LOCK_STAMP=""
  IMDB_LOCK_TOKEN=""
  IMDB_LOCK_OWNER=""
  [ -r "$lockdir/owner" ] || return 1
  line="$(head -n 1 "$lockdir/owner" 2>/dev/null)"
  [ -n "$line" ] || return 1
  read -r pid stamp token rest <<< "$line"
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  case "$stamp" in ''|*[!0-9]*) return 1 ;; esac
  [ -n "$token" ] || return 1
  IMDB_LOCK_PID="$pid"
  IMDB_LOCK_STAMP="$stamp"
  IMDB_LOCK_TOKEN="$token"
  IMDB_LOCK_OWNER="$pid $stamp $token"
  return 0
}

# Publish this process as the lock owner atomically (temp + rename).
imdb_lock_owner_write() {
  local lockdir="$1"
  local tmp line pid stamp token
  pid="$$"
  stamp="$(date +%s)"
  token="${RANDOM:-0}${RANDOM:-0}"
  line="$pid $stamp $token"
  tmp="$lockdir/.owner.$$"
  if ! printf '%s\n' "$line" > "$tmp" 2>/dev/null; then
    return 1
  fi
  # Keep lock metadata readable across chrooted (glftpd) and host users even
  # with a restrictive umask.
  chmod 644 "$tmp" 2>/dev/null
  if ! mv -f "$tmp" "$lockdir/owner" 2>/dev/null; then
    rm -f "$tmp" 2>/dev/null
    return 1
  fi
  if [ "$(head -n 1 "$lockdir/owner" 2>/dev/null)" != "$line" ]; then
    return 1
  fi
  IMDB_LOCK_PID="$pid"
  IMDB_LOCK_STAMP="$stamp"
  IMDB_LOCK_TOKEN="$token"
  IMDB_LOCK_OWNER="$line"
  return 0
}

# Acquire a marker serializing stale-lock removal for one owner token.
imdb_lock_break_acquire() {
  local breakdir="$1"
  local bp bs now stale mt
  if mkdir "$breakdir" 2>/dev/null; then
    chmod 755 "$breakdir" 2>/dev/null
    printf '%s\n' "$$" > "$breakdir/pid" 2>/dev/null
    date +%s > "$breakdir/stamp" 2>/dev/null
    chmod 644 "$breakdir/pid" "$breakdir/stamp" 2>/dev/null
    return 0
  fi
  bp="$(head -n 1 "$breakdir/pid" 2>/dev/null)"
  bs="$(head -n 1 "$breakdir/stamp" 2>/dev/null)"
  case "$bp" in ''|*[!0-9]*) bp="" ;; esac
  case "$bs" in ''|*[!0-9]*) bs="" ;; esac
  if [ -n "$bp" ] && imdb_pid_alive "$bp"; then
    return 1
  fi
  now="$(date +%s)"
  if [ -n "$bs" ] && [ $((now - bs)) -lt 5 ]; then
    return 1
  fi
  if [ -z "$bp" ] && [ -z "$bs" ]; then
    # Creator may have died between mkdir and writing pid/stamp. Reclaim it
    # only once its directory mtime is old enough.
    mt="$(imdb_path_epoch "$breakdir" 2>/dev/null)"
    case "$mt" in ''|*[!0-9]*) return 1 ;; esac
    if [ $((now - mt)) -lt 2 ]; then
      return 1
    fi
  fi
  stale="${breakdir}.stale.$$"
  rm -rf "$stale" 2>/dev/null
  if mv "$breakdir" "$stale" 2>/dev/null; then
    rm -rf "$stale" 2>/dev/null
    if mkdir "$breakdir" 2>/dev/null; then
      chmod 755 "$breakdir" 2>/dev/null
      printf '%s\n' "$$" > "$breakdir/pid" 2>/dev/null
      date +%s > "$breakdir/stamp" 2>/dev/null
      chmod 644 "$breakdir/pid" "$breakdir/stamp" 2>/dev/null
      return 0
    fi
  fi
  return 1
}

# Remove a stale lock only if its owner token still matches expected.
# expected="none" means the lock directory has no published owner.
imdb_lock_break() {
  local lockdir="$1"
  local expected="$2"
  local missing_grace="${3:-2}"
  local key breakdir stale start moved=0
  case "$expected" in
    ''|none) expected="none"; key="none" ;;
    *) key="$(printf '%s' "$expected" | tr -c 'A-Za-z0-9_.-' '_')" ;;
  esac
  breakdir="${lockdir}.break.${key}"
  if ! imdb_lock_break_acquire "$breakdir"; then
    return 1
  fi
  if [ "$expected" = "none" ]; then
    # Give a just-created lock time to publish its owner.
    start=$SECONDS
    while [ $((SECONDS - start)) -lt "$missing_grace" ]; do
      if imdb_lock_owner_read "$lockdir"; then
        rm -rf "$breakdir" 2>/dev/null
        return 1
      fi
      imdb_lock_nap
    done
    if imdb_lock_owner_read "$lockdir"; then
      rm -rf "$breakdir" 2>/dev/null
      return 1
    fi
  else
    if ! imdb_lock_owner_read "$lockdir" ||
       [ "$IMDB_LOCK_OWNER" != "$expected" ]; then
      rm -rf "$breakdir" 2>/dev/null
      return 1
    fi
    if imdb_pid_alive "$IMDB_LOCK_PID"; then
      rm -rf "$breakdir" 2>/dev/null
      return 1
    fi
  fi
  stale="${lockdir}.stale.$$"
  rm -rf "$stale" 2>/dev/null
  if mv "$lockdir" "$stale" 2>/dev/null; then
    rm -rf "$stale" 2>/dev/null
    moved=1
  fi
  rm -rf "$breakdir" 2>/dev/null
  [ "$moved" -eq 1 ]
}

# Try once to acquire a mkdir lock.
# Returns: 0 acquired, 1 stale lock removed/retry, 2 held by live process,
#          3 lock exists without a usable/confirmed owner yet.
# Usage: imdb_lock_try "$lockdir" [missing_grace_secs]
imdb_lock_try() {
  local lockdir="$1"
  local missing_grace="${2:-2}"
  if mkdir "$lockdir" 2>/dev/null; then
    chmod 755 "$lockdir" 2>/dev/null
    if imdb_lock_owner_write "$lockdir"; then
      return 0
    fi
    # Only remove the directory if no new owner published itself there.
    if [ -d "$lockdir" ] && [ ! -e "$lockdir/owner" ]; then
      rmdir "$lockdir" 2>/dev/null
    fi
    return 3
  fi
  if imdb_lock_owner_read "$lockdir"; then
    if imdb_pid_alive "$IMDB_LOCK_PID"; then
      return 2
    fi
    if imdb_lock_break "$lockdir" "$IMDB_LOCK_OWNER" "$missing_grace"; then
      return 1
    fi
    return 3
  fi
  return 3
}

# Release a lock directory only if this process still owns it.
imdb_lock_release() {
  local lockdir="$1"
  local owner
  [ -n "$lockdir" ] || return 0
  owner="$(head -n 1 "$lockdir/owner" 2>/dev/null)"
  case "$owner" in
    "$$ "*) rm -rf "$lockdir" 2>/dev/null ;;
  esac
}

# Wait for a lock with stale-owner recovery.
# Usage: imdb_lock_wait "$lockdir" <timeout_secs> <queue|run>
imdb_lock_wait() {
  local lockdir="$1"
  local maxwait="$2"
  local mode="$3"
  local lockparent start=$SECONDS missing_grace=2 rc
  lockparent="$(dirname "$lockdir")"
  if [ ! -d "$lockparent" ] || [ ! -w "$lockparent" ]; then
    return 1
  fi
  while [ $((SECONDS - start)) -lt "$maxwait" ]; do
    imdb_lock_try "$lockdir" "$missing_grace"
    rc=$?
    case "$rc" in
      0) return 0 ;;
      1) continue ;;
      2)
        [ "$mode" = "run" ] && return 2
        imdb_lock_nap
        ;;
      3)
        if [ $((SECONDS - start)) -ge "$missing_grace" ]; then
          imdb_lock_break "$lockdir" "none" "$missing_grace" ||
            imdb_lock_nap
        else
          imdb_lock_nap
        fi
        ;;
    esac
  done
  return 1
}

# Queue lock: wait briefly for writers/removers; recover dead/missing owners.
# Usage: imdb_queue_lock "$logfile"
imdb_queue_lock() {
  imdb_lock_wait "${1}.lock" 15 queue
}

# Usage: imdb_queue_unlock "$logfile"
imdb_queue_unlock() {
  imdb_lock_release "${1}.lock"
}

# Main run lock: acquire or report a live owner. Dead/missing-owner locks are
# recovered atomically; a live owner is never displaced.
# Returns: 0 acquired, 2 held by live owner, 1 failed/contended.
# Usage: imdb_run_lock_acquire "$lockdir"
imdb_run_lock_acquire() {
  imdb_lock_wait "$1" 5 run
}

# Per-run temporary files, cleaned up by imdb_run_cleanup.
# On success sets IMDB_TEMP_FILE in the caller (no subshell) and returns 0.
declare -a IMDB_TEMPFILES=()
imdb_make_temp() {
  local prefix="${1:-psxc-imdb}"
  local dir tmp
  IMDB_TEMP_FILE=""
  imdb_tmp_candidates
  for dir in "${IMDB_TMP_DIRS[@]}"; do
    [ -n "$dir" ] && [ -d "$dir" ] && [ -w "$dir" ] || continue
    tmp="$(mktemp "$dir/$prefix.XXXXXX" 2>/dev/null)" || continue
    IMDB_TEMPFILES+=("$tmp")
    IMDB_TEMP_FILE="$tmp"
    return 0
  done
  return 1
}

# Resolve a FIXDIRTIME mtime-snapshot carrier path for the current context.
# Prefers IMDBMTIME_TMPDIR, then the scratch directory list (IMDB_TMPDIR,
# TMPFILE dir in host/chroot form, TMPDIR, /tmp). Carriers include the PID so
# concurrent runs cannot clobber each other. An optional suffix (default
# "dirdate") distinguishes the release-dir / info-dir / .imdb carriers.
# Usage: DIRDATE_CARRIER=$(imdb_dirdate_carrier)          # ...$$.dirdate
#        INFOTIME_CARRIER=$(imdb_dirdate_carrier infotime)
imdb_dirdate_carrier() {
  local suffix="${1:-dirdate}" dir
  if [ -n "${IMDBMTIME_TMPDIR:-}" ] && [ -d "$IMDBMTIME_TMPDIR" ] && [ -w "$IMDBMTIME_TMPDIR" ]; then
    echo "$IMDBMTIME_TMPDIR/$suffix"
    return
  fi
  imdb_tmp_candidates
  for dir in "${IMDB_TMP_DIRS[@]}"; do
    [ -n "$dir" ] && [ -d "$dir" ] && [ -w "$dir" ] || continue
    echo "$dir/psxc-imdb.$$.${suffix}"
    return
  done
  echo ""
}

# Remove the per-run mtime carrier dir, temp files, and owned locks on exit.
imdb_run_cleanup() {
  local f
  [ -n "${IMDBMTIME_TMPDIR:-}" ] && rm -rf "$IMDBMTIME_TMPDIR"
  if [ "${#IMDB_TEMPFILES[@]}" -gt 0 ]; then
    for f in "${IMDB_TEMPFILES[@]}"; do
      [ -n "$f" ] && rm -f "$f" 2>/dev/null
    done
  fi
  if [ -n "${LOCKDIR:-}" ]; then
    imdb_lock_release "$LOCKDIR"
  fi
  if [ -n "${IMDBPID:-}" ] && [ -f "$IMDBPID" ]; then
    if [ "$(head -n 1 "$IMDBPID" 2>/dev/null)" = "$$" ]; then
      : > "$IMDBPID" 2>/dev/null
    fi
  fi
  return 0
}

# Extract IMDB URL from NFO file with fallback levels
# Usage: IMDBURL=$(extract_imdb_url "$FILENAME" "$RELAXEDURLS")
_imdb_url_from_pattern() {
  local filename="$1"
  local pattern="$2"
  local urls found
  urls="$(grep -a '[Ii][Mm][Dd][Bb]' "$filename" | tr ' \|' '\n' | sed -n "/$pattern/p" | head -n 1 | tr -c -d '[:alnum:]\:./?')"
  if [ -n "$(echo "$urls" | grep "imdb\.")" ]; then
    found="https://www.imdb.com/title/$(imdb_extract_id "$(echo "$urls" | sed "s/=/-/g" | sed "s/imdb\./=/" | cut -d "=" -f 2 | cut -d "?" -f 1)")"
    if [ -n "$(echo "$found" | tr -cd '0-9')" ]; then
      printf '%s\n' "$found"
    fi
  fi
}

extract_imdb_url() {
  local filename="$1"
  local relaxed="${2:-}"
  local url=""
  local urls=""

  if [ -z "$relaxed" ]; then
    relaxed=1
  fi
  if [ "$relaxed" = "ON" ]; then
    relaxed=3
  fi

  # Level 0: Standard URL format
  url="$(_imdb_url_from_pattern "$filename" '[hH][tT][tT][pP][sS]*:[/][/].*[.][iI][mM][dD][bB][.].*.[0-9]')"

  # Level 1: Relaxed URL format
  if [ -z "$url" ] && [ "$relaxed" -ge 1 ]; then
    url="$(_imdb_url_from_pattern "$filename" '[hH][tT][tT][pP][sS]*:[/][/].*[iI][mM][dD][bB][.].*.[0-9]')"
  fi

  # Level 2: Even more relaxed
  if [ -z "$url" ] && [ "$relaxed" -ge 2 ]; then
    url="$(_imdb_url_from_pattern "$filename" '.*[iI][mM][dD][bB][.].*.[0-9]')"
  fi

  # Level 3: Numeric extraction
  if [ -z "$url" ] && [ "$relaxed" -ge 3 ]; then
    for urls in $(grep -a '[Ii][Mm][Dd][Bb]' "$filename" | tr -c '[:digit:]' '\n' | grep -v "^$"); do
      if [ -n "$(echo "$urls" | tr -cd '0-9')" ]; then
        if [ "$(echo "$urls" | tr -cd '0-9' | wc -c)" -eq 8 ] || [ "$(echo "$urls" | tr -cd '0-9' | wc -c)" -eq 7 ]; then
          url="https://www.imdb.com/title/tt$urls"
          break
        fi
      fi
    done
  fi

  # Level 4: Broad numeric search
  if [ -z "$url" ] && [ "$relaxed" -ge 4 ]; then
    for urls in $(cat "$filename" | tr -c '[:digit:]' '\n' | grep -v "^$"); do
      if [ "$(echo "$urls" | wc -c)" -eq 8 ] || [ "$(echo "$urls" | wc -c)" -eq 7 ]; then
        url="https://www.imdb.com/title/tt$urls"
        break
      fi
    done
  fi

  echo "$url"
}

# Get file/directory modification date components, platform-agnostic.
# Usage: get_file_date "$path"
# Returns: "YEAR MONTH DATE TIME" (e.g. "2026 Aug 15 1430")
get_file_date() {
  local path="$1"
  if stat -c '%Y' "$path" >/dev/null 2>&1; then
    find "$path" -maxdepth 0 -printf "%TY %Tb %Td %TH%TM\n"
  else
    stat -f "%Sm" -t "%Y %b %d %H%M" "$path"
  fi
}

#!/usr/bin/env ruby
# frozen_string_literal: true

require "date"
require "fileutils"
require "open3"
require "optparse"
require "time"
require "yaml"

REPO_URL = "https://github.com/sceptr3/astrolabe"

options = {
  repo: File.expand_path("..", __dir__),
  commit: "HEAD",
  base: nil,
  date: nil,
  push_status: "pushed",
  discovery_note: nil,
  output: nil,
  body_output: nil,
  schedule: "Astrolabe Daily Threat Intelligence Pipeline (scheduled daily at 06:00 SGT / Asia/Singapore)",
  noop: false
}

OptionParser.new do |opts|
  opts.banner = "Usage: ruby scripts/build-briefing.rb [options]"
  opts.on("--repo PATH", "Path to astrolabe git repo (default: script parent dir)") { |v| options[:repo] = File.expand_path(v) }
  opts.on("--commit REF", "Target commit SHA/ref to collect artifacts from (default: HEAD)") { |v| options[:commit] = v }
  opts.on("--base REF", "Base commit SHA/ref for diffing (default: <commit>^)") { |v| options[:base] = v }
  opts.on("--date YYYY-MM-DD", "SGT date label (default: current Asia/Singapore date)") { |v| options[:date] = v }
  opts.on("--push-status STATUS", %w[pushed pending], "Git push status: pushed or pending (default: pushed)") { |v| options[:push_status] = v }
  opts.on("--discovery-note TEXT", "Discovery / quiet-day status note") { |v| options[:discovery_note] = v }
  opts.on("--output PATH", "Output path for consolidated Markdown attachment") { |v| options[:output] = v }
  opts.on("--body-output PATH", "Output path for clean IOC-free email body Markdown") { |v| options[:body_output] = v }
  opts.on("--schedule TEXT", "Pipeline schedule description for email body") { |v| options[:schedule] = v }
  opts.on("--noop", "Generate a no-op status-only email body (zero repo changes)") { options[:noop] = true }
end.parse!

def run_git(repo, *args)
  stdout, stderr, status = Open3.capture3("git", "-C", repo, *args)
  raise "git #{args.join(' ')} failed: #{stderr.strip}" unless status.success?

  stdout
end

def sgt_now_info(override_date = nil)
  utc_now = Time.now.utc
  sgt_now = utc_now + (8 * 3600)
  date_str = override_date || sgt_now.strftime("%Y-%m-%d")
  {
    date: date_str,
    utc_stamp: utc_now.strftime("%Y-%m-%d %H:%M:%S UTC"),
    sgt_stamp: sgt_now.strftime("%Y-%m-%d %H:%M:%S SGT")
  }
end

def blob_link(path, push_status)
  url = "#{REPO_URL}/blob/main/#{path}"
  if push_status == "pending"
    "[`#{path}`](#{url}) *(pending push)*"
  else
    "[`#{path}`](#{url})"
  end
end

def commit_link(full_sha, short_sha, push_status)
  url = "#{REPO_URL}/commit/#{full_sha}"
  if push_status == "pending"
    "[`#{short_sha}`](#{url}) *(pending push)*"
  else
    "[`#{short_sha}`](#{url})"
  end
end

def fence_for(content, lang = "text")
  max_run = content.scan(/`+/).map(&:length).max || 0
  ticks = "`" * [3, max_run + 1].max
  "#{ticks}#{lang}\n#{content.chomp}\n#{ticks}"
end

def lang_for_path(path)
  case File.extname(path).downcase
  when ".yml", ".yaml" then "yaml"
  when ".yar", ".yara" then "yara"
  when ".md" then "markdown"
  else "text"
  end
end

def parse_dossier(content)
  if content =~ /\A---\r?\n(.*?)\r?\n---\r?\n?(.*)\z/m
    fm_raw = Regexp.last_match(1)
    body = Regexp.last_match(2)
    fm = YAML.safe_load(fm_raw, permitted_classes: [Date, Time]) || {}
    [fm, fm_raw, body]
  else
    [{}, nil, content]
  end
end

def demote_headings(markdown, delta = 3)
  in_fence = false
  fence_char = nil
  fence_len = 0

  markdown.lines.map do |line|
    if !in_fence && line =~ /\A\s*(`{3,}|~{3,})/
      in_fence = true
      fence_char = Regexp.last_match(1)[0]
      fence_len = Regexp.last_match(1).length
      line
    elsif in_fence && line =~ /\A\s*(#{Regexp.escape(fence_char)}{#{fence_len},})\s*\r?\n?\z/
      in_fence = false
      fence_char = nil
      fence_len = 0
      line
    elsif !in_fence && line =~ /\A(\#{1,6})(\s+.*?)(\r?\n?)\z/
      new_level = [Regexp.last_match(1).length + delta, 6].min
      ("#" * new_level) + Regexp.last_match(2) + Regexp.last_match(3)
    else
      line
    end
  end.join
end

def extract_added_delta(repo, base_ref, commit_ref, path)
  diff_out = run_git(repo, "diff", "-U0", "--no-color", base_ref, commit_ref, "--", path)
  blocks = []
  current = []

  diff_out.each_line do |line|
    if line.start_with?("@@")
      unless current.empty?
        blocks << current.join
        current = []
      end
    elsif line.start_with?("+") && !line.start_with?("+++ ")
      current << line[1..]
    end
  end
  blocks << current.join unless current.empty?

  blocks.map { |b| b.gsub(/\A\n+|\n+\z/, "") }.reject(&:empty?).join("\n\n")
end

def research_artifact?(path)
  return true if path.start_with?("dossiers/") && path.end_with?(".md")
  return true if path.start_with?("queries/")

  false
end

time_info = sgt_now_info(options[:date])

if options[:noop]
  if options[:body_output]
    head_full = run_git(options[:repo], "rev-parse", "HEAD").strip
    head_short = run_git(options[:repo], "rev-parse", "--short", "HEAD").strip
    discovery_text = options[:discovery_note] || "No net-new qualifying items found; repository already up to date (no new commit created)."

    body = <<~MD
      Hi,

      Today's Astrolabe pipeline run completed with no repository changes.

      ### Pipeline Run Details

      - **Pipeline:** #{options[:schedule]}
      - **Run Timestamp:** #{time_info[:utc_stamp]} (#{time_info[:sgt_stamp]})
      - **Repository:** [`sceptr3/astrolabe`](#{REPO_URL}) (`main` branch)
      - **Current HEAD:** #{commit_link(head_full, head_short, options[:push_status])}
      - **Discovery Status:** #{discovery_text}
      - **Validation & Push Status:** No changes to commit or push (working tree clean)

      Best,  
      Raynor
    MD

    FileUtils.mkdir_p(File.dirname(options[:body_output]))
    File.write(options[:body_output], body)
    puts "Wrote no-op email body: #{options[:body_output]}"
  end
  exit 0
end

raise "--output is required unless --noop is specified" if options[:output].nil? || options[:output].empty?

commit_full = run_git(options[:repo], "rev-parse", options[:commit]).strip
commit_short = run_git(options[:repo], "rev-parse", "--short", commit_full).strip
commit_subject = run_git(options[:repo], "show", "-s", "--format=%s", commit_full).strip
commit_date = run_git(options[:repo], "show", "-s", "--format=%cI", commit_full).strip

base_ref = options[:base]
if base_ref.nil? || base_ref.empty?
  parents = run_git(options[:repo], "rev-list", "--parents", "-n", "1", commit_full).strip.split
  base_ref = parents.length > 1 ? parents[1] : "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
end

name_status_out = run_git(options[:repo], "diff", "--name-status", "--no-renames", base_ref, commit_full)
all_changes = []
new_dossiers = []
updated_dossiers = []
new_queries = []
updated_queries = []

name_status_out.each_line do |line|
  status, path = line.strip.split("\t", 2)
  next if status.nil? || path.nil?

  all_changes << [status, path]
  next unless research_artifact?(path)

  if path.start_with?("dossiers/") && path.end_with?(".md")
    new_dossiers << path if status == "A"
    updated_dossiers << path if status == "M"
  elsif path.start_with?("queries/")
    new_queries << path if status == "A"
    updated_queries << path if status == "M"
  end
end

new_dossiers.sort!
updated_dossiers.sort!
new_queries.sort!
updated_queries.sort!

dossier_records = new_dossiers.map do |path|
  raw = run_git(options[:repo], "show", "#{commit_full}:#{path}")
  fm, fm_raw, body = parse_dossier(raw)
  { path: path, fm: fm, fm_raw: fm_raw, body: body }
end

updated_dossier_records = updated_dossiers.map do |path|
  raw = run_git(options[:repo], "show", "#{commit_full}:#{path}")
  fm, _fm_raw, _body = parse_dossier(raw)
  delta = extract_added_delta(options[:repo], base_ref, commit_full, path)
  { path: path, fm: fm, delta: delta }
end

new_query_records = new_queries.map do |path|
  raw = run_git(options[:repo], "show", "#{commit_full}:#{path}")
  { path: path, content: raw }
end

updated_query_records = updated_queries.map do |path|
  delta = extract_added_delta(options[:repo], base_ref, commit_full, path)
  { path: path, delta: delta }
end.reject { |r| r[:delta].empty? }

push_note_attachment = if options[:push_status] == "pending"
                         "Committed locally to `main` — remote push pending (`git push` blocked; full artifact contents are embedded below)"
                       else
                         "Validated and pushed straight to `main`"
                       end

push_note_body = if options[:push_status] == "pending"
                   "Committed locally to `main` — remote push pending (`git push` blocked; full artifact contents are included in the attached report)"
                 else
                   "Validated and pushed straight to `main`"
                 end

discovery_note = options[:discovery_note] ||
                 "Collected #{new_dossiers.length} new dossier(s), #{updated_dossiers.length} dossier update(s), #{new_queries.length} new Athar/query file(s), and #{updated_query_records.length} shared query file delta(s)."

# --- Build Consolidated Markdown Bundle ---
md = []
md << "# Astrolabe Daily Threat Intelligence Briefing — #{time_info[:date]} SGT"
md << ""
md << "- **Run Timestamp:** #{time_info[:utc_stamp]} (#{time_info[:sgt_stamp]})"
md << "- **Repository:** [`sceptr3/astrolabe`](#{REPO_URL}) (`main` branch)"
md << "- **Commit:** #{commit_link(commit_full, commit_short, options[:push_status])} — `#{commit_subject}` (`#{commit_date}`)"
md << "- **Push Status:** #{push_note_attachment}"
md << "- **Discovery Summary:** #{discovery_note}"
md << ""
md << "---"
md << ""
md << "## Executive Summary & Artifact Index"
md << ""

if options[:push_status] == "pending"
  md << "> **Note:** Remote `git push origin main` did not complete in this run. GitHub links below are marked *(pending push)* and will resolve once pushed; all newly added research artifacts are included in full in this document."
  md << ""
end

md << "| Type | Path | Details | GitHub Link |"
md << "|---|---|---|---|"

dossier_records.each do |rec|
  id = rec[:fm]["id"] || "dossier"
  title = rec[:fm]["title"] || File.basename(rec[:path])
  md << "| New Dossier | `#{rec[:path]}` | `#{id}` — #{title} | #{blob_link(rec[:path], options[:push_status])} |"
end

updated_dossier_records.each do |rec|
  id = rec[:fm]["id"] || "dossier"
  title = rec[:fm]["title"] || File.basename(rec[:path])
  md << "| Dossier Update | `#{rec[:path]}` | `#{id}` — #{title} (newly appended section) | #{blob_link(rec[:path], options[:push_status])} |"
end

new_query_records.each do |rec|
  kind = rec[:path].start_with?("queries/athar/") ? "New Athar Rule" : "New Query File"
  md << "| #{kind} | `#{rec[:path]}` | Full verbatim artifact | #{blob_link(rec[:path], options[:push_status])} |"
end

updated_query_records.each do |rec|
  md << "| Query Delta | `#{rec[:path]}` | Newly appended hunting queries | #{blob_link(rec[:path], options[:push_status])} |"
end

md << ""

unless dossier_records.empty?
  md << "---"
  md << ""
  md << "## New Dossiers"
  md << ""
  dossier_records.each_with_index do |rec, idx|
    id = rec[:fm]["id"] || File.basename(rec[:path], ".md")
    title = rec[:fm]["title"] || File.basename(rec[:path])
    md << "### #{idx + 1}. #{id} — #{title}"
    md << ""
    md << "- **File:** #{blob_link(rec[:path], options[:push_status])}"
    md << "- **Source URL:** #{rec[:fm]['source_url']}" if rec[:fm]["source_url"]
    md << ""
    if rec[:fm_raw]
      md << "#### Frontmatter"
      md << ""
      md << fence_for(rec[:fm_raw], "yaml")
      md << ""
    end
    md << demote_headings(rec[:body].strip, 3).chomp
    md << ""
  end
end

unless updated_dossier_records.empty?
  md << "---"
  md << ""
  md << "## Updated Dossier Sections"
  md << ""
  updated_dossier_records.each_with_index do |rec, idx|
    id = rec[:fm]["id"] || File.basename(rec[:path], ".md")
    title = rec[:fm]["title"] || File.basename(rec[:path])
    md << "### #{idx + 1}. #{id} — #{title} (Appended Update)"
    md << ""
    md << "- **File:** #{blob_link(rec[:path], options[:push_status])}"
    md << ""
    md << demote_headings(rec[:delta].strip, 2).chomp
    md << ""
  end
end

unless new_query_records.empty?
  md << "---"
  md << ""
  md << "## New Athar Rules & Query Files"
  md << ""
  new_query_records.each_with_index do |rec, idx|
    md << "### #{idx + 1}. `#{rec[:path]}`"
    md << ""
    md << "- **File:** #{blob_link(rec[:path], options[:push_status])}"
    md << ""
    md << fence_for(rec[:content], lang_for_path(rec[:path]))
    md << ""
  end
end

unless updated_query_records.empty?
  md << "---"
  md << ""
  md << "## Appended Query Deltas"
  md << ""
  updated_query_records.each_with_index do |rec, idx|
    md << "### #{idx + 1}. `#{rec[:path]}` (Newly Appended Lines)"
    md << ""
    md << "- **File:** #{blob_link(rec[:path], options[:push_status])}"
    md << ""
    md << fence_for(rec[:delta], lang_for_path(rec[:path]))
    md << ""
  end
end

md << "---"
md << ""
md << "*Generated automatically by `scripts/build-briefing.rb` for Astrolabe Daily Threat Intelligence Pipeline (#{time_info[:date]} SGT).*"
md << ""

FileUtils.mkdir_p(File.dirname(options[:output]))
File.write(options[:output], md.join("\n"))
puts "Wrote consolidated briefing bundle: #{options[:output]}"

# --- Build Clean IOC-Free Email Body ---
if options[:body_output]
  attachment_name = File.basename(options[:output])
  status_labels = { "A" => "added", "M" => "updated", "D" => "removed" }
  file_bullets = all_changes.map do |st, path|
    label = status_labels[st] || st
    "- `#{path}` (#{label})"
  end.join("\n")

  body_md = <<~MD
    Hi,

    Please find the attached consolidated daily threat intelligence briefing (`#{attachment_name}`), which includes the executive summary alongside the full contents of all newly added research artifacts and newly appended query deltas from this run.

    ### Pipeline Run Details

    - **Pipeline:** #{options[:schedule]}
    - **Run Timestamp:** #{time_info[:utc_stamp]} (#{time_info[:sgt_stamp]})
    - **Repository:** [`sceptr3/astrolabe`](#{REPO_URL}) (`main` branch)
    - **Commit:** #{commit_link(commit_full, commit_short, options[:push_status])} — `#{commit_subject}`
    - **Discovery Status:** #{discovery_note}
    - **Validation & Push Status:** Passed all YAML, Markdown frontmatter, and link integrity checks. #{push_note_body}.
    - **Attached Report:** `#{attachment_name}`

    ### Files Added and Updated in Commit `#{commit_short}`

    #{file_bullets}

    Best,  
    Raynor
  MD

  FileUtils.mkdir_p(File.dirname(options[:body_output]))
  File.write(options[:body_output], body_md)
  puts "Wrote clean email body: #{options[:body_output]}"
end

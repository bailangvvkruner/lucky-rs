package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// ---------------- Docker images, upgrade pipeline, advanced image ops ----------------

func dockerStreamLines(b []byte) ([]string, []string) {
	var lines, errors []string
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		var v map[string]any
		if json.Unmarshal([]byte(line), &v) == nil {
			errMsg := ""
			if ed := dMap(v["errorDetail"]); ed != nil {
				errMsg = dStr(ed["message"])
			}
			if errMsg == "" {
				errMsg = dStr(v["error"])
			}
			if errMsg != "" {
				errors = append(errors, errMsg)
				continue
			}
			if st := dStr(v["stream"]); st != "" {
				for _, l := range strings.Split(st, "\n") {
					l = strings.TrimRight(l, " \t\r")
					if strings.TrimSpace(l) != "" {
						lines = append(lines, l)
					}
				}
				continue
			}
			if st := dStr(v["status"]); st != "" {
				lines = append(lines, "["+st+"]")
				continue
			}
			continue
		}
		lines = append(lines, line)
	}
	return lines, errors
}

func dockerTail(lines []string, n int) string {
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func (m *dockerManager) pullRef(fromImage, tag string) (map[string]any, error) {
	path := "/images/create?fromImage=" + dockerEnc(fromImage)
	if tag != "" {
		path += "&tag=" + dockerEnc(tag)
	}
	status, b, err := m.doJSON("POST", path, nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("docker image pull HTTP %d: %s", status, string(b))
	}
	output := string(b)
	var errs []string
	lastStatus := ""
	for _, line := range strings.Split(output, "\n") {
		var v map[string]any
		if json.Unmarshal([]byte(line), &v) != nil {
			continue
		}
		errMsg := ""
		if ed := dMap(v["errorDetail"]); ed != nil {
			errMsg = dStr(ed["message"])
		}
		if errMsg == "" {
			errMsg = dStr(v["error"])
		}
		if errMsg != "" {
			errs = append(errs, errMsg)
		}
		if st := dStr(v["status"]); st != "" {
			lastStatus = st
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	var outLines []string
	for _, l := range strings.Split(output, "\n") {
		if strings.TrimSpace(l) != "" {
			outLines = append(outLines, l)
		}
	}
	return map[string]any{
		"status":  "success",
		"image":   fromImage,
		"tag":     tag,
		"message": lastStatus,
		"output":  dockerTail(outLines, 20),
	}, nil
}

func (m *dockerManager) pullStream(fromImage, tag string) ([]string, error) {
	path := "/images/create?fromImage=" + dockerEnc(fromImage)
	if tag != "" {
		path += "&tag=" + dockerEnc(tag)
	}
	status, b, err := m.streamCollect("POST", path, nil, "", 4*1024*1024)
	if err != nil {
		return nil, err
	}
	lines, errs := dockerStreamLines(b)
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	if status < 200 || status >= 300 {
		tail := dockerTail(lines, 8)
		if tail == "" {
			tail = strings.TrimSpace(string(b))
		}
		return nil, fmt.Errorf("docker pull HTTP %d: %s", status, tail)
	}
	return lines, nil
}

func (m *dockerManager) distributionDigest(repo, tag string) (string, error) {
	m.regFailMu.Lock()
	if m.regFailMsg != "" && time.Since(m.regFailTime) < 60*time.Second {
		msg := m.regFailMsg
		m.regFailMu.Unlock()
		return "", fmt.Errorf("%s", msg)
	}
	m.regFailMu.Unlock()
	path := "/distribution/" + dockerEnc(repo) + "/json"
	if tag != "" {
		path += "?tag=" + dockerEnc(tag)
	}
	status, b, err := m.doJSON("GET", path, nil)
	setFail := func(msg string) {
		m.regFailMu.Lock()
		m.regFailMsg = msg
		m.regFailTime = time.Now()
		m.regFailMu.Unlock()
	}
	if err != nil {
		setFail(err.Error())
		return "", err
	}
	if status >= 200 && status < 300 {
		m.regFailMu.Lock()
		m.regFailMsg = ""
		m.regFailTime = time.Time{}
		m.regFailMu.Unlock()
		var v map[string]any
		if json.Unmarshal(b, &v) == nil {
			if d := dStr(dMapPath(v, "Descriptor", "digest")); d != "" {
				return d, nil
			}
		}
		return "", fmt.Errorf("distribution response missing digest")
	}
	msg := fmt.Sprintf("docker distribution HTTP %d: %s", status, strings.TrimSpace(string(b)))
	setFail(msg)
	return "", fmt.Errorf("%s", msg)
}

func dockerNormDigest(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "sha256:")
	return strings.ToLower(s)
}

func dockerDigestMatches(a, b string) bool {
	an, bn := dockerNormDigest(a), dockerNormDigest(b)
	if an == "" || bn == "" {
		return false
	}
	return an == bn || (len(an) >= 12 && strings.HasPrefix(bn, an)) || (len(bn) >= 12 && strings.HasPrefix(an, bn))
}

func dockerImageLocalDigest(inspect map[string]any, repo string) string {
	want := repo + "@"
	arr := dArr(inspect["RepoDigests"])
	for _, it := range arr {
		s := dStr(it)
		if strings.HasPrefix(s, want) {
			if _, dig, ok := strings.Cut(s, "@"); ok {
				return dig
			}
		}
	}
	if len(arr) > 0 {
		if _, dig, ok := strings.Cut(dStr(arr[0]), "@"); ok {
			return dig
		}
	}
	return dStr(inspect["Id"])
}

func (m *dockerManager) containersUsingImage(imageRef, imageID string) []any {
	status, b, err := m.doJSON("GET", "/containers/json?all=1", nil)
	if err != nil {
		return nil
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		return nil
	}
	var out []any
	for _, it := range dArr(v) {
		c := dMap(it)
		if c == nil {
			continue
		}
		img := dStr(c["Image"])
		iid := dStr(c["ImageID"])
		cid := dStr(c["Id"])
		matched := (imageID != "" && iid == imageID) || (imageRef != "" && img == imageRef)
		if !matched && imageRef != "" && cid != "" {
			if insp, err := m.inspectContainer(cid); err == nil {
				if cfgImg := dStr(dMapPath(insp, "Config", "Image")); cfgImg != "" {
					matched = dockerRefEquivalent(cfgImg, imageRef)
				}
			}
		}
		if matched {
			if cv := dockerContainerView(it); cv != nil {
				out = append(out, cv)
			}
		}
	}
	return out
}

func (m *dockerManager) checkImageUpdate(imageRef, imageIDHint string, pullIfMissing bool) map[string]any {
	repo, tag := dockerRefParts(imageRef)
	local, hasLocal := m.inspectImage(imageRef)
	localID := ""
	if hasLocal {
		localID = dStr(local["Id"])
	}
	if !hasLocal && imageIDHint != "" {
		local, hasLocal = m.inspectImage(imageIDHint)
		if hasLocal {
			localID = dStr(local["Id"])
		}
	}
	if localID == "" {
		localID = imageIDHint
	}
	localDigest := ""
	if hasLocal {
		localDigest = dockerImageLocalDigest(local, repo)
	}
	hasUpdate := false
	method := "skipped"
	remoteDigest := ""
	reason := ""
	errText := ""
	imagePulled := false
	oldImageID := localID
	newImageID := localID
	if !hasLocal {
		method = "error"
		errText = "image not found: " + imageRef
	} else if tag == "" && strings.Contains(imageRef, "@") {
		method = "skipped"
	} else {
		d, derr := m.distributionDigest(repo, tag)
		if derr == nil {
			remoteDigest = d
			method = "digest"
			hasUpdate = localDigest != "" && !dockerDigestMatches(remoteDigest, localDigest)
		} else if pullIfMissing {
			if _, perr := m.pullStream(repo, tag); perr == nil {
				imagePulled = true
				if insp, ok := m.inspectImage(imageRef); ok {
					newImageID = dStr(insp["Id"])
					localDigest = dockerImageLocalDigest(insp, repo)
				}
				if d2, e2 := m.distributionDigest(repo, tag); e2 == nil {
					remoteDigest = d2
					method = "digest"
					hasUpdate = localDigest != "" && !dockerDigestMatches(remoteDigest, localDigest)
				} else {
					method = "pull"
					hasUpdate = newImageID != "" && newImageID != oldImageID
					if !hasUpdate {
						remoteDigest = localDigest
					}
				}
			} else {
				method = "pull_required"
				reason = "registry_unavailable"
				if derr.Error() != "" {
					errText = derr.Error()
				} else {
					errText = perr.Error()
				}
			}
		} else {
			method = "pull_required"
			reason = "registry_unavailable"
			errText = derr.Error()
		}
	}
	containers := m.containersUsingImage(imageRef, localID)
	var outdated []string
	for _, it := range containers {
		c := dMap(it)
		if c == nil {
			continue
		}
		cid := dStr(c["Id"])
		cimg := dStr(c["ImageID"])
		if localID != "" && cimg != "" && cimg != localID {
			outdated = append(outdated, cid)
		}
	}
	if len(outdated) > 0 {
		hasUpdate = true
		if method == "pull_required" || method == "skipped" {
			method = "digest"
			if reason == "" {
				reason = "container_image_drift"
			}
		}
		if hasLocal && method != "" && method != "error" {
			imagePulled = true
		}
	}
	if method == "error" {
		hasUpdate = false
	}
	if newImageID == "" {
		newImageID = localID
	}
	data := map[string]any{
		"image_id":           localID,
		"image_ref":          imageRef,
		"has_update":         hasUpdate,
		"check_method":       method,
		"check_time":         float64(time.Now().UnixMilli()) / 1000.0,
		"local_digest":       localDigest,
		"remote_digest":      remoteDigest,
		"original_image_ref": imageRef,
		"target_image_ref":   imageRef,
		"pull_image_ref":     imageRef,
		"old_image_id":       oldImageID,
		"new_image_id":       newImageID,
		"image_pulled":       imagePulled,
		"reason":             reason,
		"error":              errText,
		"container_count":    len(containers),
		"containers_outdated": len(outdated),
	}
	_, refTag := dockerRefParts(imageRef)
	data["is_backup"] = strings.HasSuffix(refTag, "_luckydocker")
	return data
}

func (m *dockerManager) statusUpsert(data map[string]any) {
	imageID := strings.TrimSpace(dStr(data["image_id"]))
	if imageID == "" {
		return
	}
	imageRef := dStr(data["image_ref"])
	m.upgradeMu.Lock()
	defer m.upgradeMu.Unlock()
	entry, ok := m.upgradeStatus[imageID]
	if !ok {
		entry = map[string]any{
			"image_id":         imageID,
			"image_refs":       []any{},
			"has_update":       false,
			"check_method":     "",
			"check_time":       0.0,
			"local_digest":     "",
			"remote_digest":    "",
			"dismissed":        false,
			"reference_checks": map[string]any{},
		}
		m.upgradeStatus[imageID] = entry
	}
	prevUpdate := dBool(entry["has_update"])
	refs := dStringList(entry["image_refs"])
	if imageRef != "" {
		found := false
		for _, r := range refs {
			if r == imageRef {
				found = true
				break
			}
		}
		if !found {
			refs = append(refs, imageRef)
		}
	}
	newUpdate := dBool(data["has_update"])
	entry["image_refs"] = dStringSliceToAny(refs)
	for _, k := range []string{"has_update", "check_method", "check_time", "local_digest", "remote_digest", "new_image_id", "old_image_id", "image_pulled", "reason", "error"} {
		if v, ok := data[k]; ok {
			entry[k] = v
		}
	}
	if newUpdate && !prevUpdate {
		entry["dismissed"] = false
	}
	if imageRef != "" {
		rc := dMap(entry["reference_checks"])
		if rc == nil {
			rc = map[string]any{}
			entry["reference_checks"] = rc
		}
		rc[imageRef] = dockerDeepCopyAny(data)
	}
}

// ---- images router ----

func (m *dockerManager) handleImages(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) == 0 {
		if r.Method != http.MethodGet {
			return false
		}
		m.handleImagesList(w, r)
		return true
	}
	switch segs[0] {
	case "pull":
		if r.Method == http.MethodPost {
			m.handleImagePull(w, r)
			return true
		}
	case "pull-async":
		if r.Method == http.MethodPost {
			m.handleImagePullAsync(w, r)
			return true
		}
	case "pull-with-backup":
		if r.Method == http.MethodPost {
			m.handleImagePullWithBackup(w, r)
			return true
		}
	case "remove":
		if r.Method == http.MethodDelete {
			m.handleImageRemoveQuery(w, r)
			return true
		}
	case "upgrade-status":
		if r.Method == http.MethodGet {
			m.handleUpgradeStatus(w, r)
			return true
		}
		if r.Method == http.MethodDelete {
			m.upgradeMu.Lock()
			m.upgradeStatus = map[string]map[string]any{}
			m.upgradeMu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0, "cleared": true})
			return true
		}
	case "upgrade-check":
		if r.Method == http.MethodPost {
			m.handleUpgradeCheck(w, r)
			return true
		}
	case "upgrade-check-ws":
		if r.Method == http.MethodGet {
			m.handleUpgradeCheckWS(w, r)
			return true
		}
	case "upgrade-check-metadata":
		if r.Method == http.MethodPost {
			m.handleUpgradeCheckMetadata(w, r)
			return true
		}
	case "upgrade-dismiss":
		if r.Method == http.MethodPost {
			m.handleUpgradeDismiss(w, r)
			return true
		}
	case "upgrade-cleanup":
		if r.Method == http.MethodPost {
			m.handleUpgradeCleanup(w, r)
			return true
		}
	case "upgrade-plan":
		if r.Method == http.MethodPost {
			m.handleUpgradePlan(w, r)
			return true
		}
	case "upgrade-containers-async":
		if r.Method == http.MethodPost {
			m.handleUpgradeContainersAsync(w, r)
			return true
		}
	case "remove-saved-digest":
		if r.Method == http.MethodPost {
			m.handleRemoveSavedDigest(w, r)
			return true
		}
	case "backup-tag":
		if r.Method == http.MethodPost {
			m.handleImageBackupTag(w, r)
			return true
		}
	case "containers":
		if r.Method == http.MethodGet {
			m.handleImageContainers(w, r)
			return true
		}
	case "search":
		if r.Method == http.MethodPost {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "image search requires registry network access which is not enabled", "results": []any{}})
			return true
		}
	case "push":
		if r.Method == http.MethodPost {
			m.handleImagePush(w, r)
			return true
		}
	case "build":
		if r.Method == http.MethodPost {
			m.handleImageBuild(w, r)
			return true
		}
	case "build-from-git":
		if r.Method == http.MethodPost {
			m.handleImageBuildFromGit(w, r)
			return true
		}
	case "build-from-zip":
		if r.Method == http.MethodPost {
			m.handleImageBuildFromZip(w, r)
			return true
		}
	case "import":
		if r.Method == http.MethodPost {
			m.handleImageImport(w, r)
			return true
		}
	case "load":
		if r.Method == http.MethodPost {
			m.handleImageLoad(w, r)
			return true
		}
	}
	key := segs[0]
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			m.handleImageGet(w, r, key)
			return true
		case http.MethodDelete:
			m.handleImageDelete(w, r, key)
			return true
		}
		return false
	}
	action := segs[1]
	switch action {
	case "tag":
		if r.Method == http.MethodPost {
			m.handleImageTag(w, r, key)
			return true
		}
	case "history":
		if r.Method == http.MethodGet {
			m.handleImageHistory(w, r, key)
			return true
		}
	case "tags":
		if r.Method == http.MethodGet {
			m.handleImageTags(w, r, key)
			return true
		}
	case "filesystem":
		if r.Method == http.MethodGet {
			m.handleImageFilesystem(w, r, key)
			return true
		}
	default:
		if r.Method == http.MethodGet {
			m.handleImageGet(w, r, key)
			return true
		}
		if r.Method == http.MethodPost || r.Method == http.MethodDelete {
			m.handleImageAction(w, r, key, action)
			return true
		}
	}
	return false
}

func (m *dockerManager) handleImagesList(w http.ResponseWriter, r *http.Request) {
	status, b, err := m.doJSON("GET", "/images/json", nil)
	if err != nil {
		writeJSON(w, 200, dockerUnavailableWith(err))
		return
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		writeJSON(w, 200, dockerUnavailableWith(jerr))
		return
	}
	list := dArr(v)
	if list == nil {
		list = []any{}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "list": list, "images": list})
}

func (m *dockerManager) handleImageGet(w http.ResponseWriter, r *http.Request, key string) {
	status, b, err := m.doJSON("GET", "/images/"+dockerEnc(key)+"/json", nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
		return
	}
	v, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error(), "key": key})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "image": v, "info": v})
}

func (m *dockerManager) handleImagePull(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	image := strings.TrimSpace(dFirstString(b, "image", "Image", "name", "Name", "fromImage"))
	if image == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing image name"})
		return
	}
	fromImage, tag := dockerSplitImageTag(image)
	path := "/images/create?fromImage=" + dockerEnc(fromImage)
	if tag != "" {
		path += "&tag=" + dockerEnc(tag)
	}
	status, out, err := m.doJSON("POST", path, nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "image": image})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker image pull HTTP %d: %s", status, string(out)), "image": image})
		return
	}
	lines := []string{}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "action": "pull", "image": image, "output": dockerTail(lines, 20)})
}

func (m *dockerManager) handleImagePullAsync(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	rawImage := strings.TrimSpace(dFirstString(b, "image", "image_ref", "fromImage"))
	if rawImage == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing image name"})
		return
	}
	explicitTag := strings.TrimSpace(dStr(b["tag"]))
	var fromImage, tag string
	if explicitTag == "" {
		repo, t := dockerSplitImageTag(rawImage)
		fromImage = repo
		if t != "" {
			tag = t
		} else {
			tag = "latest"
		}
	} else {
		fromImage = rawImage
		tag = explicitTag
	}
	// An already running pull for the same reference is reported so the panel
	// can attach to it instead of starting a duplicate.
	refKey := fromImage + ":" + tag
	m.tasksMu.Lock()
	var existing map[string]any
	for _, t := range m.tasks {
		if dStr(t["type"]) == "image_pull" && (dStr(t["status"]) == "running" || dStr(t["status"]) == "pending") {
			if dStr(t["message"]) == "pulling "+refKey {
				existing = dockerDeepCopyMap(t)
				break
			}
		}
	}
	m.tasksMu.Unlock()
	if existing != nil {
		writeJSON(w, 200, map[string]any{"ret": 0, "task_id": dStr(existing["id"]), "task": existing, "existing_task": true, "image": fromImage, "tag": tag})
		return
	}
	task := m.newTask("image_pull", "pulling "+refKey)
	taskID := m.taskPush(task)
	res, err := m.pullRef(fromImage, tag)
	if err != nil {
		m.taskUpdate(taskID, "failed", 100, err.Error(), map[string]any{"error": err.Error()})
		t := m.taskSnapshot(taskID)
		if t == nil {
			t = task
		}
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "task_id": taskID, "task": t})
		return
	}
	m.taskUpdate(taskID, "success", 100, "image pulled", res)
	t := m.taskSnapshot(taskID)
	if t == nil {
		t = task
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "task_id": taskID, "task": t, "result": res, "image": fromImage, "tag": tag})
}

func (m *dockerManager) handleImagePullWithBackup(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	imageRef := strings.TrimSpace(dFirstString(b, "image_ref", "image"))
	if imageRef == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing image_ref"})
		return
	}
	backup := dFirstBool(b, true, "backup_tag", "backupTag")
	backupTag := ""
	if backup {
		if info, ok := m.inspectImage(imageRef); ok {
			id := dStr(info["Id"])
			if id != "" {
				repo, tag := dockerSplitImageTag(imageRef)
				if tag == "" {
					tag = "latest"
				}
				backupTag = fmt.Sprintf("%s:%s_%s_%s_luckydocker", repo, tag, time.Now().Format("20060102"), strings.ToLower(randomHex(4)))
				suffix := backupTag[len(repo)+1:]
				_, _, _ = m.doJSON("POST", fmt.Sprintf("/images/%s/tag?repo=%s&tag=%s", dockerEnc(id), dockerEnc(repo), dockerEnc(suffix)), map[string]any{})
			}
		}
	}
	fromImage, tag := dockerSplitImageTag(imageRef)
	res, err := m.pullRef(fromImage, tag)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "image_ref": imageRef, "backup_tag": backupTag, "backup_image_ref": backupTag})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "status": "success", "image_ref": imageRef, "backup_tag": backupTag, "backup_image_ref": backupTag, "result": res})
}

func dockerQueryForce(r *http.Request) bool {
	v := strings.ToLower(dQuery(r, "force"))
	return !(v == "false" || v == "0" || v == "no") && v != ""
}

func dockerQueryTrue(r *http.Request, keys ...string) bool {
	v := strings.ToLower(dQuery(r, keys...))
	return v == "true" || v == "1" || v == "yes"
}

func (m *dockerManager) handleImageDelete(w http.ResponseWriter, r *http.Request, key string) {
	force := dockerQueryForce(r)
	noprune := dockerQueryTrue(r, "noprune")
	path := fmt.Sprintf("/images/%s?force=%t&noprune=%t", dockerEnc(key), force, noprune)
	status, b, err := m.doJSON("DELETE", path, nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
		return
	}
	if status >= 200 && status < 300 {
		writeJSON(w, 200, map[string]any{"ret": 0, "action": "remove", "key": key, "deleted": []any{}})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker image remove HTTP %d: %s", status, string(b)), "key": key})
}

func (m *dockerManager) handleImageRemoveQuery(w http.ResponseWriter, r *http.Request) {
	tag := dQuery(r, "tag", "key", "id")
	if tag == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "tag is required"})
		return
	}
	force := dockerQueryForce(r)
	noprune := dockerQueryTrue(r, "noprune")
	path := fmt.Sprintf("/images/%s?force=%t&noprune=%t", dockerEnc(tag), force, noprune)
	status, b, err := m.doJSON("DELETE", path, nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": tag})
		return
	}
	if status >= 200 && status < 300 {
		writeJSON(w, 200, map[string]any{"ret": 0, "action": "remove", "key": tag})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker image remove HTTP %d: %s", status, string(b)), "key": tag})
}

func (m *dockerManager) handleImageTag(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	repo := strings.TrimSpace(dFirstString(b, "repository", "repo"))
	tag := strings.TrimSpace(dStr(b["tag"]))
	if tag == "" {
		tag = "latest"
	}
	if repo == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "repository is required"})
		return
	}
	status, bytesOut, err := m.doJSON("POST", fmt.Sprintf("/images/%s/tag?repo=%s&tag=%s", dockerEnc(key), dockerEnc(repo), dockerEnc(tag)), map[string]any{})
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker image tag HTTP %d: %s", status, string(bytesOut))})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "action": "tag", "repository": repo, "tag": tag})
}

func (m *dockerManager) handleImageHistory(w http.ResponseWriter, r *http.Request, key string) {
	status, b, err := m.doJSON("GET", "/images/"+dockerEnc(key)+"/history", nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
		return
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error(), "key": key})
		return
	}
	list := dArr(v)
	if list == nil {
		list = []any{}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "history": list, "list": list})
}

func (m *dockerManager) handleImageTags(w http.ResponseWriter, r *http.Request, key string) {
	status, b, err := m.doJSON("GET", "/images/"+dockerEnc(key)+"/json", nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
		return
	}
	v, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error(), "key": key})
		return
	}
	tags := v["RepoTags"]
	if tags == nil {
		tags = []any{}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "tags": tags, "repo_tags": tags})
}

func (m *dockerManager) handleImageContainers(w http.ResponseWriter, r *http.Request) {
	imageRef := dQuery(r, "image_ref", "image")
	referenceFilter := dQuery(r, "reference_filter")
	trackedOnly := dockerQueryTrue(r, "tracked_ref_only")
	imageID := ""
	if info, ok := m.inspectImage(imageRef); ok {
		imageID = dStr(info["Id"])
	}
	out := m.containersUsingImage(imageRef, imageID)
	if trackedOnly || referenceFilter != "" {
		wanted := referenceFilter
		if wanted == "" {
			wanted = imageRef
		}
		kept := make([]any, 0)
		for _, it := range out {
			c := dMap(it)
			if c == nil {
				continue
			}
			cid := dStr(c["Id"])
			img := dStr(c["Image"])
			ok := wanted != "" && img == wanted
			if !ok && cid != "" {
				if insp, err := m.inspectContainer(cid); err == nil {
					if cfgImg := dStr(dMapPath(insp, "Config", "Image")); cfgImg != "" {
						ok = dockerRefEquivalent(cfgImg, wanted)
					}
				}
			}
			if !trackedOnly && referenceFilter != "" {
				ok = true
			}
			if ok {
				kept = append(kept, c)
			}
		}
		out = kept
	}
	if out == nil {
		out = []any{}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "containers": out, "list": out})
}

func (m *dockerManager) handleImageBackupTag(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	imageRef := strings.TrimSpace(dFirstString(b, "image_ref", "image"))
	if imageRef == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "image_ref is required"})
		return
	}
	imageID := ""
	if info, ok := m.inspectImage(imageRef); ok {
		imageID = dStr(info["Id"])
	}
	if imageID == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "image not found", "image_ref": imageRef})
		return
	}
	repo, tag := dockerSplitImageTag(imageRef)
	originalTag := tag
	if originalTag == "" {
		originalTag = "latest"
	}
	suffix := fmt.Sprintf("%s_%s_%s_luckydocker", originalTag, time.Now().Format("20060102"), strings.ToLower(randomHex(4)))
	backupTag := repo + ":" + suffix
	status, bytesOut, err := m.doJSON("POST", fmt.Sprintf("/images/%s/tag?repo=%s&tag=%s", dockerEnc(imageID), dockerEnc(repo), dockerEnc(suffix)), map[string]any{})
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker tag HTTP %d: %s", status, string(bytesOut))})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "backup_tag": suffix, "backup_image_ref": backupTag, "image_ref": imageRef, "image_id": imageID})
}

// ---- image upgrade pipeline ----

func (m *dockerManager) handleUpgradeStatus(w http.ResponseWriter, r *http.Request) {
	filter := dQuery(r, "image_ref")
	m.upgradeMu.Lock()
	data := map[string]any{}
	for id, v := range m.upgradeStatus {
		if filter != "" {
			found := false
			for _, ref := range dStringList(v["image_refs"]) {
				if ref == filter {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		data[id] = dockerDeepCopyAny(v)
	}
	m.upgradeMu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0, "data": data, "status": data, "upgrades": data, "active": false, "tasks": map[string]any{}, "items": []any{}})
}

func (m *dockerManager) handleUpgradeCheck(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	imageRef := strings.TrimSpace(dFirstString(b, "image_ref", "image"))
	imageIDHint := dStr(b["image_id"])
	if imageRef == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "image_ref is required"})
		return
	}
	pullIf := dFirstBool(b, false, "pull_if_missing_digest", "pull_if_missing")
	data := m.checkImageUpdate(imageRef, imageIDHint, pullIf)
	m.statusUpsert(data)
	if dStr(data["check_method"]) == "error" {
		msg := dStr(data["error"])
		if msg == "" {
			msg = "image check failed"
		}
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": msg, "data": data})
		return
	}
	out := dockerDeepCopyMap(data)
	out["ret"] = 0
	out["data"] = data
	writeJSON(w, 200, out)
}

func (m *dockerManager) handleUpgradeCheckMetadata(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	imageRef := strings.TrimSpace(dFirstString(b, "image_ref", "image"))
	imageIDHint := dStr(b["image_id"])
	if imageRef == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "image_ref is required"})
		return
	}
	pullIf := dBool(b["pull_if_missing_digest"])
	data := m.checkImageUpdate(imageRef, imageIDHint, pullIf)
	m.statusUpsert(data)
	if dStr(data["check_method"]) == "error" {
		msg := dStr(data["error"])
		if msg == "" {
			msg = "image check failed"
		}
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": msg, "data": data})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "data": data})
}

func (m *dockerManager) handleUpgradeCheckWS(w http.ResponseWriter, r *http.Request) {
	imageRef := dQuery(r, "image_ref", "image")
	containerID := dQuery(r, "container_id")
	if strings.TrimSpace(imageRef) == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "image_ref is required"})
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid websocket upgrade"})
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writePlain(w, 500, "hijack unsupported")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	accept := wsAccept(key)
	if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"); err != nil {
		return
	}
	_ = rw.Flush()
	send := func(v map[string]any) bool {
		b, _ := json.Marshal(v)
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		return wsWriteFrame(rw.Writer, 0x1, b) == nil
	}
	if !send(map[string]any{"type": "progress", "progress": 4, "step": "init", "message": "开始检查镜像更新"}) {
		return
	}
	if !send(map[string]any{"type": "progress", "progress": 18, "step": "inspect", "message": "读取本地镜像信息"}) {
		return
	}
	data := m.checkImageUpdate(imageRef, containerID, true)
	method := dStr(data["check_method"])
	if !send(map[string]any{"type": "progress", "progress": 72, "step": "compare", "message": "比较镜像版本"}) {
		return
	}
	m.statusUpsert(data)
	if method != "error" {
		if !send(map[string]any{"type": "progress", "progress": 96, "step": "finalize", "message": "检测完成"}) {
			return
		}
	}
	if !send(map[string]any{"type": "complete", "data": data}) {
		return
	}
	// Serve ping/pong briefly until the client closes (Rust loop).
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	for {
		op, payload, err := wsReadFrame(rw.Reader)
		if err != nil {
			return
		}
		if op == 0x8 {
			_ = wsWriteFrame(rw.Writer, 0x8, payload)
			return
		}
		if op == 0x9 {
			_ = wsWriteFrame(rw.Writer, 0xA, payload)
			continue
		}
		if op == 0x1 {
			var v map[string]any
			if json.Unmarshal(payload, &v) == nil {
				switch dStr(v["type"]) {
				case "ping":
					send(map[string]any{"type": "pong"})
				case "cancel":
					send(map[string]any{"type": "cancelled"})
					return
				}
			}
		}
	}
}

func (m *dockerManager) handleUpgradeDismiss(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	imageID := strings.TrimSpace(dStr(b["image_id"]))
	imageRef := strings.TrimSpace(dStr(b["image_ref"]))
	m.upgradeMu.Lock()
	defer m.upgradeMu.Unlock()
	dismissed := 0
	if imageID != "" {
		if entry, ok := m.upgradeStatus[imageID]; ok {
			entry["dismissed"] = true
			if imageRef != "" {
				if rc := dMap(entry["reference_checks"]); rc != nil {
					if rv := dMap(rc[imageRef]); rv != nil {
						rv["dismissed"] = true
					}
				}
			}
			dismissed++
		}
	} else if imageRef != "" {
		for _, entry := range m.upgradeStatus {
			found := false
			for _, ref := range dStringList(entry["image_refs"]) {
				if ref == imageRef {
					found = true
					break
				}
			}
			if found {
				entry["dismissed"] = true
				dismissed++
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "dismissed": dismissed, "image_id": imageID, "image_ref": imageRef})
}

func (m *dockerManager) handleUpgradeCleanup(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	action := dStr(b["action"])
	if action == "" {
		action = "retry"
	}
	seen := map[string]bool{}
	var ids []string
	for _, key := range []string{"image_ids", "old_image_ids"} {
		for _, it := range dArr(b[key]) {
			if s := dStr(it); s != "" {
				if !seen[s] {
					seen[s] = true
					ids = append(ids, s)
				}
			}
		}
	}
	if s := dStr(b["image_id"]); s != "" && !seen[s] {
		seen[s] = true
		ids = append(ids, s)
	}
	sort.Strings(ids)
	removed := []string{}
	failed := []any{}
	for _, id := range ids {
		status, bytesOut, err := m.doJSON("DELETE", fmt.Sprintf("/images/%s?force=false&noprune=false", dockerEnc(id)), nil)
		if err != nil {
			failed = append(failed, map[string]any{"image_id": id, "error": err.Error()})
			continue
		}
		if status >= 200 && status < 300 {
			removed = append(removed, id)
		} else {
			failed = append(failed, map[string]any{"image_id": id, "error": fmt.Sprintf("HTTP %d: %s", status, strings.TrimSpace(string(bytesOut)))})
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "action": action, "cleaned": true, "removed": dStringSliceToAny(removed), "failed": failed, "removed_count": len(removed)})
}

func (m *dockerManager) handleRemoveSavedDigest(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	id := strings.TrimSpace(dFirstString(b, "image_id", "image_ref"))
	if id == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "image_id is required"})
		return
	}
	m.upgradeMu.Lock()
	removed := []string{}
	if _, ok := m.upgradeStatus[id]; ok {
		delete(m.upgradeStatus, id)
		removed = append(removed, id)
	}
	var keys []string
	for k, v := range m.upgradeStatus {
		for _, ref := range dStringList(v["image_refs"]) {
			if ref == id {
				keys = append(keys, k)
				break
			}
		}
	}
	for _, k := range keys {
		delete(m.upgradeStatus, k)
		removed = append(removed, k)
	}
	m.upgradeMu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0, "removed": dStringSliceToAny(removed), "image_id": id})
}

func dockerPlanRevision(rows []any, request map[string]any) string {
	h := sha256.New()
	rb, _ := json.Marshal(rows)
	h.Write(rb)
	h.Write([]byte("|"))
	keys := make([]string, 0, len(request))
	for k := range request {
		if k == "plan_revision" || k == "request_key" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte("="))
		vb, _ := json.Marshal(request[k])
		h.Write(vb)
		h.Write([]byte(";"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (m *dockerManager) handleUpgradePlan(w http.ResponseWriter, r *http.Request) {
	req, _ := dockerReadBodyMap(r)
	imageRef := strings.TrimSpace(dFirstString(req, "image_ref", "image"))
	if imageRef == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "code": "image_upgrade_target_missing", "msg": "image_ref is required"})
		return
	}
	local, ok := m.inspectImage(imageRef)
	if !ok {
		repo, tag := dockerRefParts(imageRef)
		if _, err := m.pullStream(repo, tag); err == nil {
			local, ok = m.inspectImage(imageRef)
		}
	}
	if !ok {
		writeJSON(w, 200, map[string]any{"ret": 1, "code": "image_upgrade_target_missing", "msg": "image not found: " + imageRef})
		return
	}
	targetID := dStr(local["Id"])
	requested := dStringList(req["container_ids"])
	containers := m.containersUsingImage(imageRef, targetID)
	selfIDs := m.selfContainerIDs()
	rows := make([]any, 0)
	for _, it := range containers {
		c := dMap(it)
		if c == nil {
			continue
		}
		cid := dStr(c["Id"])
		if cid == "" {
			continue
		}
		if len(requested) > 0 {
			hit := false
			for _, rq := range requested {
				if strings.HasPrefix(cid, rq) || strings.HasPrefix(rq, cid) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
		}
		project := dStr(c["compose_project"])
		service := dStr(c["compose_service"])
		stateTxt := dStr(c["State"])
		if stateTxt == "" {
			stateTxt = "unknown"
		}
		curImageID := dStr(c["ImageID"])
		name := ""
		if arr := dArr(c["Names"]); len(arr) > 0 {
			name = strings.TrimPrefix(dStr(arr[0]), "/")
		}
		action := "upgrade"
		if project != "" {
			action = "rebuild"
		}
		self := false
		for _, s := range selfIDs {
			if s == cid {
				self = true
			}
		}
		rows = append(rows, map[string]any{
			"container_id":      cid,
			"name":              name,
			"project":           project,
			"service":           service,
			"compose_project":   project,
			"state":             stateTxt,
			"image_id":          curImageID,
			"target_image_id":   targetID,
			"action":            action,
			"needs_recreate":    curImageID != targetID,
			"self_container":    self,
		})
	}
	if len(rows) == 0 {
		writeJSON(w, 200, map[string]any{
			"ret": 1, "code": "image_upgrade_no_containers", "msg": "no containers use image " + imageRef,
			"plan": map[string]any{"rows": []any{}, "revision": "", "request": req},
		})
		return
	}
	selfUpdate := false
	upgradeCount, rebuildCount := 0, 0
	for _, it := range rows {
		row := dMap(it)
		if dBool(row["self_container"]) {
			selfUpdate = true
		}
		if dStr(row["action"]) == "upgrade" {
			upgradeCount++
		} else {
			rebuildCount++
		}
	}
	counts := map[string]any{"upgrade": upgradeCount, "rebuild": rebuildCount, "total": len(rows)}
	revision := dockerPlanRevision(rows, req)
	planRequest := map[string]any{}
	for k, v := range req {
		planRequest[k] = v
	}
	planRequest["plan_revision"] = revision
	planRequest["image_ref"] = imageRef
	if ids := dStringList(req["container_ids"]); len(ids) == 0 {
		rowIDs := make([]string, 0, len(rows))
		for _, it := range rows {
			rowIDs = append(rowIDs, dStr(dMap(it)["container_id"]))
		}
		planRequest["container_ids"] = dStringSliceToAny(rowIDs)
	}
	writeJSON(w, 200, map[string]any{
		"ret":          0,
		"schema_version": 1,
		"plan": map[string]any{
			"revision":        revision,
			"request":         planRequest,
			"rows":            rows,
			"counts":          counts,
			"self_update":     selfUpdate,
			"image_ref":       imageRef,
			"target_image_id": targetID,
		},
		"rows":        rows,
		"self_update": selfUpdate,
		"counts":      counts,
	})
}

func (m *dockerManager) upgradeOneContainer(containerID, imageRef string) map[string]any {
	insp, err := m.inspectContainer(containerID)
	if err != nil {
		return map[string]any{"container_id": containerID, "container_name": "", "status": "failed", "error": err.Error()}
	}
	name := strings.TrimPrefix(dStr(insp["Name"]), "/")
	labels := dMap(dMapPath(insp, "Config", "Labels"))
	project := ""
	if labels != nil {
		project = dStr(labels["com.docker.compose.project"])
	}
	oldImageID := dStr(insp["Image"])
	cfg := dMap(insp["Config"])
	config := map[string]any{}
	if cfg != nil {
		config = dockerDeepCopyMap(cfg)
	}
	config["Image"] = imageRef
	hostConfig := dMap(insp["HostConfig"])
	if hostConfig == nil {
		hostConfig = map[string]any{}
	}
	requestKey := fmt.Sprintf("upgrade:%s:%s:%.3f", containerID, imageRef, float64(time.Now().UnixMilli())/1000.0)
	payload := map[string]any{
		"name":                     name,
		"config":                   config,
		"hostConfig":               dockerDeepCopyMap(hostConfig),
		"acknowledge_compose_drift": true,
		"auto_start":               true,
		"remove_old":               true,
		"request_key":              requestKey,
	}
	resp := m.editContainer(containerID, payload)
	ok := dInt64(resp["ret"]) == 0
	status := "failed"
	if ok {
		if project == "" {
			status = "upgraded"
		} else {
			status = "rebuilt"
		}
	}
	var errVal any
	if !ok {
		if msg := dStr(resp["msg"]); msg != "" {
			errVal = msg
		} else {
			errVal = "upgrade failed"
		}
	}
	warnings := resp["warnings"]
	if warnings == nil {
		warnings = []any{}
	}
	cleanup := resp["cleanup"]
	if cleanup == nil {
		cleanup = map[string]any{"status": "completed"}
	}
	return map[string]any{
		"container_id":     containerID,
		"container_name":   name,
		"compose_project":  project,
		"status":           status,
		"error":            errVal,
		"warnings":         warnings,
		"cleanup":          cleanup,
		"old_image_id":     oldImageID,
		"new_container_id": resp["container_id"],
	}
}

func (m *dockerManager) handleUpgradeContainersAsync(w http.ResponseWriter, r *http.Request) {
	req, _ := dockerReadBodyMap(r)
	imageRef := strings.TrimSpace(dFirstString(req, "image_ref", "image"))
	if imageRef == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "image_ref is required"})
		return
	}
	ids := dStringList(req["container_ids"])
	task := m.newTask("image_upgrade", "upgrading containers to "+imageRef)
	taskID := m.taskPush(task)
	go func() {
		m.taskSetProgress(taskID, 4, "preparing image upgrade")
		repo, tag := dockerRefParts(imageRef)
		pullError := ""
		if _, err := m.pullStream(repo, tag); err != nil {
			pullError = err.Error()
		}
		local, ok := m.inspectImage(imageRef)
		if !ok {
			msg := "image not available: " + imageRef
			if pullError != "" {
				msg = "image pull failed: " + pullError
			}
			m.taskUpdate(taskID, "failed", 100, msg, map[string]any{"error": msg, "results": []any{}, "summary": map[string]any{}})
			return
		}
		targetID := dStr(local["Id"])
		m.taskSetProgress(taskID, 12, "image ready")
		containerIDs := append([]string(nil), ids...)
		if len(containerIDs) == 0 {
			for _, it := range m.containersUsingImage(imageRef, targetID) {
				if cid := dStr(dMap(it)["Id"]); cid != "" {
					containerIDs = append(containerIDs, cid)
				}
			}
		}
		selfIDs := m.selfContainerIDs()
		total := len(containerIDs)
		if total < 1 {
			total = 1
		}
		results := make([]any, 0)
		oldImages := []string{}
		for idx, cid := range containerIDs {
			progress := 15 + (idx*80)/total
			m.taskSetProgress(taskID, progress, "upgrading container "+cid)
			isSelf := false
			for _, s := range selfIDs {
				if s == cid {
					isSelf = true
				}
			}
			if isSelf {
				m.taskAppendOutput(taskID, "skip self container "+cid)
				results = append(results, map[string]any{
					"container_id": cid, "container_name": "", "status": "skipped", "error": nil,
					"warnings": []any{"self_container_requires_manual_restart"}, "cleanup": map[string]any{"status": "completed"},
				})
				continue
			}
			row := m.upgradeOneContainer(cid, imageRef)
			if old := dStr(row["old_image_id"]); old != "" && old != targetID {
				oldImages = append(oldImages, old)
			}
			okFlag := dStr(row["status"]) != "failed"
			tag := "failed"
			if okFlag {
				tag = "ok"
			}
			m.taskAppendOutput(taskID, fmt.Sprintf("%s %s: %s", tag, cid, dStr(row["error"])))
			results = append(results, row)
		}
		failed, skipped, upgraded, rebuilt := 0, 0, 0, 0
		for _, it := range results {
			switch dStr(dMap(it)["status"]) {
			case "failed":
				failed++
			case "skipped":
				skipped++
			case "upgraded":
				upgraded++
			case "rebuilt":
				rebuilt++
			}
		}
		sort.Strings(oldImages)
		uniq := oldImages[:0]
		for i, s := range oldImages {
			if i == 0 || s != oldImages[i-1] {
				uniq = append(uniq, s)
			}
		}
		oldImages = uniq
		summary := map[string]any{"total": len(results), "upgraded": upgraded, "rebuilt": rebuilt, "skipped": skipped, "failed": failed}
		status := "success"
		if failed > 0 {
			if failed < len(results) {
				status = "partial"
			} else {
				status = "failed"
			}
		}
		message := fmt.Sprintf("upgrade finished: %d upgraded, %d rebuilt, %d skipped, %d failed", upgraded, rebuilt, skipped, failed)
		m.taskUpdate(taskID, status, 100, message, map[string]any{
			"results": results, "summary": summary, "old_image_ids": dStringSliceToAny(oldImages),
			"image_ref": imageRef, "target_image_id": targetID, "pull_error": pullError,
		})
	}()
	t := m.taskSnapshot(taskID)
	if t == nil {
		t = task
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "task_id": taskID, "task": t})
}

// ---- advanced image operations: build/zip/git/import/load/push/filesystem ----

func dockerBuildContextFromRequest(b map[string]any) ([]dockerTarFile, string, error) {
	var files []dockerTarFile
	dockerfileName := "Dockerfile"
	for _, k := range []string{"dockerfile_name", "dockerfile"} {
		if s := dStr(b[k]); s != "" && (strings.Contains(s, "Dockerfile") || strings.Contains(s, "/")) {
			dockerfileName = s
			break
		}
	}
	fileObj := dMap(b["files"])
	if fileObj == nil {
		fileObj = dMap(b["context_files"])
	}
	keys := make([]string, 0, len(fileObj))
	for k := range fileObj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, name := range keys {
		content := fileObj[name]
		var data []byte
		if s, ok := content.(string); ok {
			if strings.HasPrefix(s, "base64:") {
				dec, err := base64.StdEncoding.DecodeString(s[len("base64:"):])
				if err != nil {
					return nil, "", fmt.Errorf("invalid base64 in %s: %v", name, err)
				}
				data = dec
			} else {
				data = []byte(s)
			}
		} else {
			jb, _ := json.Marshal(content)
			data = jb
		}
		files = append(files, dockerTarFile{name: strings.TrimPrefix(name, "/"), data: data})
	}
	dfText := ""
	for _, k := range []string{"dockerfile_content", "dockerfile_text"} {
		if s := dStr(b[k]); s != "" {
			dfText = s
			break
		}
	}
	if dfText != "" {
		found := false
		for _, f := range files {
			if f.name == dockerfileName {
				found = true
			}
		}
		if !found {
			files = append(files, dockerTarFile{name: dockerfileName, data: []byte(dfText)})
		}
	}
	if len(files) == 0 {
		if text := dStr(b["dockerfile"]); strings.Contains(text, "\n") {
			files = append(files, dockerTarFile{name: "Dockerfile", data: []byte(text)})
			dockerfileName = "Dockerfile"
		}
	}
	if len(files) == 0 {
		return nil, "", fmt.Errorf("build requires files or dockerfile content")
	}
	return files, dockerfileName, nil
}

func (m *dockerManager) buildExecute(path, tag string, contextTar []byte) map[string]any {
	task := m.newTask("image_build", "building "+tag)
	taskID := m.taskPush(task)
	status, b, err := m.streamCollect("POST", path, contextTar, "application/x-tar", 16*1024*1024)
	if err != nil {
		m.taskUpdate(taskID, "failed", 100, err.Error(), map[string]any{"error": err.Error()})
		return map[string]any{"ret": 1, "msg": err.Error(), "task_id": taskID}
	}
	lines, errs := dockerStreamLines(b)
	output := strings.Join(lines, "\n")
	imageID := ""
	for _, line := range strings.Split(string(b), "\n") {
		var v map[string]any
		if json.Unmarshal([]byte(line), &v) == nil {
			if id := dStr(dMapPath(v, "aux", "ID")); id != "" {
				imageID = id
			}
		}
	}
	if len(errs) > 0 || status < 200 || status >= 300 {
		msg := ""
		if len(errs) > 0 {
			msg = strings.Join(errs, "; ")
		} else {
			msg = fmt.Sprintf("docker build HTTP %d: %s", status, dockerTail(lines, 6))
		}
		m.taskUpdate(taskID, "failed", 100, msg, map[string]any{"error": msg, "output": output})
		return map[string]any{"ret": 1, "msg": msg, "tag": tag, "output": output, "task_id": taskID}
	}
	if imageID == "" {
		if insp, ok := m.inspectImage(tag); ok {
			imageID = dStr(insp["Id"])
		}
	}
	result := map[string]any{"status": "success", "tag": tag, "image_id": imageID, "output": output}
	m.taskUpdate(taskID, "success", 100, "image built", result)
	return map[string]any{"ret": 0, "tag": tag, "image_id": imageID, "output": output, "result": result, "task_id": taskID}
}

func (m *dockerManager) buildRun(tag, dockerfileName string, contextTar []byte, nocache, pull bool, buildargs, labels any, target, networkmode string) map[string]any {
	path := fmt.Sprintf("/build?t=%s&dockerfile=%s&rm=1&forcerm=1&q=0", dockerEnc(tag), dockerEnc(dockerfileName))
	if nocache {
		path += "&nocache=1"
	}
	if pull {
		path += "&pull=1"
	}
	if target != "" {
		path += "&target=" + dockerEnc(target)
	}
	if networkmode != "" {
		path += "&networkmode=" + dockerEnc(networkmode)
	}
	if dMap(buildargs) != nil {
		path += "&buildargs=" + dockerEnc(mapToJSONString(buildargs))
	}
	if dMap(labels) != nil {
		path += "&labels=" + dockerEnc(mapToJSONString(labels))
	}
	return m.buildExecute(path, tag, contextTar)
}

func dockerBoolish(s string) bool {
	return s == "true" || s == "1" || s == "yes"
}

func (m *dockerManager) handleImageBuild(w http.ResponseWriter, r *http.Request) {
	body, err := dockerReadBody(r, 0)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid request body"})
		return
	}
	ct := r.Header.Get("Content-Type")
	tag := ""
	dockerfileName := "Dockerfile"
	nocache, pull := false, false
	var buildargs, labels any = nil, nil
	target, networkmode := "", ""
	var contextTar []byte
	if strings.Contains(ct, "multipart/form-data") {
		parsed := dockerParseMultipart(ct, body)
		if parsed.file == nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing build context archive"})
			return
		}
		contextTar = parsed.file
		tag = parsed.fields["tag"]
		if v, ok := parsed.fields["dockerfile"]; ok {
			dockerfileName = v
		}
		nocache = dockerBoolish(parsed.fields["nocache"])
		pull = dockerBoolish(parsed.fields["pull"])
		if v, ok := parsed.fields["buildargs"]; ok {
			var jb any
			if json.Unmarshal([]byte(v), &jb) == nil {
				buildargs = jb
			}
		}
		if v, ok := parsed.fields["labels"]; ok {
			var jb any
			if json.Unmarshal([]byte(v), &jb) == nil {
				labels = jb
			}
		}
		target = parsed.fields["target"]
		networkmode = parsed.fields["networkmode"]
	} else {
		b := dockerParseJSONBytes(body)
		tag = strings.TrimSpace(dFirstString(b, "tag", "image", "name"))
		if tag == "" {
			if repo := dStr(b["repository"]); repo != "" {
				t := dFirstString(b, "version", "image_tag")
				if t == "" {
					t = "latest"
				}
				tag = repo + ":" + t
			}
		}
		nocache = dBool(b["nocache"])
		pull = dBool(b["pull"])
		if v, ok := b["buildargs"]; ok {
			buildargs = v
		} else if v, ok := b["build_args"]; ok {
			buildargs = v
		}
		if v, ok := b["labels"]; ok {
			labels = v
		}
		target = dStr(b["target"])
		networkmode = dStr(b["networkmode"])
		if b64 := dFirstString(b, "context_tar_base64", "context_tar", "tar_base64"); b64 != "" {
			if _, rhs, ok := strings.Cut(b64, "base64,"); ok {
				b64 = rhs
			}
			dec, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if derr != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid context_tar_base64: " + derr.Error()})
				return
			}
			contextTar = dec
		} else {
			files, name, cerr := dockerBuildContextFromRequest(b)
			if cerr != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": cerr.Error()})
				return
			}
			dockerfileName = name
			contextTar = dockerTarBuild(files)
		}
	}
	if tag == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "tag is required"})
		return
	}
	writeJSON(w, 200, m.buildRun(tag, dockerfileName, contextTar, nocache, pull, buildargs, labels, target, networkmode))
}

func dockerZipExtract(b []byte) ([]dockerTarFile, error) {
	if len(b) < 4 || !bytes.Equal(b[:2], []byte("PK")) {
		return nil, fmt.Errorf("not a zip archive")
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("zip end of central directory not found")
	}
	var out []dockerTarFile
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(f.Name, "./"), "/")
		if name == "" {
			continue
		}
		bad := false
		for _, seg := range strings.Split(name, "/") {
			if seg == ".." {
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("zip entry %s: %v", name, err)
		}
		data, rerr := io.ReadAll(rc)
		_ = rc.Close()
		if rerr != nil {
			return nil, fmt.Errorf("zip deflate entry %s: %v", name, rerr)
		}
		out = append(out, dockerTarFile{name: name, data: data})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("zip archive contains no files")
	}
	return out, nil
}

func (m *dockerManager) handleImageBuildFromZip(w http.ResponseWriter, r *http.Request) {
	body, err := dockerReadBody(r, 0)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid request body"})
		return
	}
	ct := r.Header.Get("Content-Type")
	tag := ""
	dockerfileName := "Dockerfile"
	nocache, pull := false, false
	var buildargs, labels any = nil, nil
	target, networkmode := "", ""
	var zipBytes []byte
	if strings.Contains(ct, "multipart/form-data") {
		parsed := dockerParseMultipart(ct, body)
		if parsed.file == nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing zip archive"})
			return
		}
		zipBytes = parsed.file
		tag = parsed.fields["tag"]
		if v, ok := parsed.fields["dockerfile"]; ok {
			dockerfileName = v
		}
		nocache = dockerBoolish(parsed.fields["nocache"])
		pull = dockerBoolish(parsed.fields["pull"])
		if v, ok := parsed.fields["buildargs"]; ok {
			var jb any
			if json.Unmarshal([]byte(v), &jb) == nil {
				buildargs = jb
			}
		}
		if v, ok := parsed.fields["labels"]; ok {
			var jb any
			if json.Unmarshal([]byte(v), &jb) == nil {
				labels = jb
			}
		}
	} else if strings.Contains(ct, "json") || (len(body) > 0 && body[0] == '{') {
		b := dockerParseJSONBytes(body)
		tag = strings.TrimSpace(dFirstString(b, "tag", "image"))
		nocache = dBool(b["nocache"])
		pull = dBool(b["pull"])
		buildargs = b["buildargs"]
		labels = b["labels"]
		target = dStr(b["target"])
		networkmode = dStr(b["networkmode"])
		if name := dStr(b["dockerfile"]); name != "" && !strings.Contains(name, "\n") {
			dockerfileName = name
		}
		b64 := dFirstString(b, "file_base64", "zip_base64", "data_base64")
		if b64 == "" {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "file_base64 (zip archive) is required"})
			return
		}
		dec, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if derr != nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid file_base64: " + derr.Error()})
			return
		}
		zipBytes = dec
	} else {
		tag = dQuery(r, "tag", "image")
		if v := dQuery(r, "dockerfile"); v != "" {
			dockerfileName = v
		}
		nocache = dockerBoolish(dQuery(r, "nocache"))
		pull = dockerBoolish(dQuery(r, "pull"))
		zipBytes = body
	}
	if tag == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "tag is required"})
		return
	}
	files, zerr := dockerZipExtract(zipBytes)
	if zerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": zerr.Error()})
		return
	}
	contextTar := dockerTarBuild(files)
	writeJSON(w, 200, m.buildRun(tag, dockerfileName, contextTar, nocache, pull, buildargs, labels, target, networkmode))
}

func (m *dockerManager) handleImageBuildFromGit(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	repoURL := strings.TrimSpace(dFirstString(b, "repo", "url", "git"))
	if repoURL == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "repo url is required"})
		return
	}
	tag := strings.TrimSpace(dFirstString(b, "tag", "image"))
	if tag == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "tag is required"})
		return
	}
	gitRef := dFirstString(b, "ref", "branch")
	subdir := dFirstString(b, "context_dir", "subdir")
	dockerfileName := dStr(b["dockerfile"])
	if dockerfileName == "" {
		dockerfileName = "Dockerfile"
	}
	nocache := dBool(b["nocache"])
	pull := dBool(b["pull"])
	buildargs := b["buildargs"]
	labels := b["labels"]
	remote := repoURL
	if gitRef != "" || subdir != "" {
		remote += "#"
		if gitRef != "" {
			remote += gitRef
		}
		if subdir != "" {
			remote += ":" + subdir
		}
	}
	path := fmt.Sprintf("/build?remote=%s&t=%s&dockerfile=%s&rm=1&forcerm=1", dockerEnc(remote), dockerEnc(tag), dockerEnc(dockerfileName))
	if nocache {
		path += "&nocache=1"
	}
	if pull {
		path += "&pull=1"
	}
	if dMap(buildargs) != nil {
		path += "&buildargs=" + dockerEnc(mapToJSONString(buildargs))
	}
	if dMap(labels) != nil {
		path += "&labels=" + dockerEnc(mapToJSONString(labels))
	}
	writeJSON(w, 200, m.buildExecute(path, tag, nil))
}

func (m *dockerManager) handleImageImport(w http.ResponseWriter, r *http.Request) {
	body, err := dockerReadBody(r, 0)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid request body"})
		return
	}
	ct := r.Header.Get("Content-Type")
	repository := ""
	tag := "latest"
	var tarBytes []byte
	if strings.Contains(ct, "multipart/form-data") {
		parsed := dockerParseMultipart(ct, body)
		if parsed.file == nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing image archive"})
			return
		}
		tarBytes = parsed.file
		repository = dFirstStringStr(parsed.fields, "repository", "repo")
		if t, ok := parsed.fields["tag"]; ok {
			tag = t
		}
	} else if strings.Contains(ct, "json") {
		b := dockerParseJSONBytes(body)
		repository = dFirstString(b, "repository", "repo")
		if t := dStr(b["tag"]); t != "" {
			tag = t
		}
		b64 := dFirstString(b, "file_base64", "data_base64")
		if b64 == "" {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "file_base64 is required for JSON import"})
			return
		}
		dec, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if derr != nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid file_base64: " + derr.Error()})
			return
		}
		tarBytes = dec
	} else {
		tarBytes = body
	}
	if len(tarBytes) == 0 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "empty image archive"})
		return
	}
	path := "/images/create?fromSrc=-"
	if repository != "" {
		path += "&repo=" + dockerEnc(repository)
		if tag != "" {
			path += "&tag=" + dockerEnc(tag)
		}
	}
	status, out, err := m.streamCollect("POST", path, tarBytes, "application/x-tar", 8*1024*1024)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	lines, errs := dockerStreamLines(out)
	if len(errs) > 0 || status < 200 || status >= 300 {
		msg := ""
		if len(errs) > 0 {
			msg = strings.Join(errs, "; ")
		} else {
			msg = fmt.Sprintf("docker import HTTP %d: %s", status, strings.TrimSpace(string(out)))
		}
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": msg, "output": strings.Join(lines, "\n")})
		return
	}
	imageID := ""
	reference := ""
	if repository != "" {
		reference = repository + ":" + tag
		if insp, ok := m.inspectImage(reference); ok {
			imageID = dStr(insp["Id"])
		}
	}
	writeJSON(w, 200, map[string]any{
		"ret": 0, "repository": repository, "tag": tag, "image_ref": reference, "image_id": imageID, "output": strings.Join(lines, "\n"),
	})
}

func dFirstStringStr(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := m[k]; v != "" {
			return v
		}
	}
	return ""
}

func (m *dockerManager) handleImageLoad(w http.ResponseWriter, r *http.Request) {
	body, err := dockerReadBody(r, 0)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid request body"})
		return
	}
	ct := r.Header.Get("Content-Type")
	var tarBytes []byte
	if strings.Contains(ct, "multipart/form-data") {
		parsed := dockerParseMultipart(ct, body)
		if parsed.file == nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing image archive"})
			return
		}
		tarBytes = parsed.file
	} else {
		tarBytes = body
	}
	if len(tarBytes) == 0 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "empty image archive"})
		return
	}
	quiet := 0
	if strings.Contains(ct, "quiet") {
		quiet = 1
	}
	path := fmt.Sprintf("/images/load?quiet=%d", quiet)
	status, out, err := m.streamCollect("POST", path, tarBytes, "application/x-tar", 8*1024*1024)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	lines, errs := dockerStreamLines(out)
	if len(errs) > 0 || status < 200 || status >= 300 {
		msg := ""
		if len(errs) > 0 {
			msg = strings.Join(errs, "; ")
		} else {
			msg = fmt.Sprintf("docker load HTTP %d: %s", status, strings.TrimSpace(string(out)))
		}
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": msg, "output": strings.Join(lines, "\n")})
		return
	}
	loaded := []string{}
	for _, l := range lines {
		if strings.HasPrefix(l, "Loaded image: ") {
			if s := strings.TrimSpace(strings.TrimPrefix(l, "Loaded image: ")); s != "" {
				loaded = append(loaded, s)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "loaded": dStringSliceToAny(loaded), "output": strings.Join(lines, "\n")})
}

func (m *dockerManager) handleImagePush(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	image := strings.TrimSpace(dFirstString(b, "image", "image_ref", "name"))
	if image == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "image is required"})
		return
	}
	repo, refTag := dockerRefParts(image)
	tag := strings.TrimSpace(dStr(b["tag"]))
	if tag == "" {
		tag = refTag
	}
	askedRef := repo + ":" + tag
	path := fmt.Sprintf("/images/%s/push?tag=%s", dockerEnc(repo), dockerEnc(tag))
	username := dStr(b["username"])
	password := dStr(b["password"])
	extra := map[string]string{}
	if username != "" {
		server := repo
		if i := strings.IndexByte(repo, '/'); i >= 0 {
			server = repo[:i]
		}
		raw := mapToJSONString(map[string]any{"username": username, "password": password, "serveraddress": server})
		extra["X-Registry-Auth"] = base64.StdEncoding.EncodeToString([]byte(raw))
	}
	status, out, err := m.streamCollectWithHeaders("POST", path, nil, "", 8*1024*1024, extra)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	lines, errs := dockerStreamLines(out)
	digest := ""
	for _, line := range strings.Split(string(out), "\n") {
		var v map[string]any
		if json.Unmarshal([]byte(line), &v) == nil {
			if d := dStr(dMapPath(v, "aux", "Digest")); d != "" {
				digest = d
			}
		}
	}
	if len(errs) > 0 || status < 200 || status >= 300 {
		msg := ""
		if len(errs) > 0 {
			msg = strings.Join(errs, "; ")
		} else {
			msg = fmt.Sprintf("docker push HTTP %d: %s", status, strings.TrimSpace(string(out)))
		}
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": msg, "image": image, "output": strings.Join(lines, "\n")})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "image": image, "reference": askedRef, "digest": digest, "output": strings.Join(lines, "\n")})
}

func (m *dockerManager) streamCollectWithHeaders(method, path string, body []byte, contentType string, capBytes int, headers map[string]string) (int, []byte, error) {
	socket := m.socketPath()
	client := dockerHTTPClient(socket, 0, 60*time.Second)
	defer client.CloseIdleConnections()
	req, err := http.NewRequest(method, "http://localhost"+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("docker request build: %v", err)
	}
	req.Host = "localhost"
	req.Header.Set("Connection", "close")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s", dockerNetErr(socket, err))
	}
	defer resp.Body.Close()
	limit := int64(capBytes)
	if limit <= 0 {
		limit = 1 << 30
	}
	out, rerr := io.ReadAll(io.LimitReader(resp.Body, limit))
	if rerr != nil {
		return resp.StatusCode, out, fmt.Errorf("docker response body: %v", rerr)
	}
	return resp.StatusCode, out, nil
}

func (m *dockerManager) handleImageFilesystem(w http.ResponseWriter, r *http.Request, key string) {
	wantPath := dQuery(r, "path")
	if wantPath == "" {
		wantPath = "/"
	}
	wantDownload := dockerQueryTrue(r, "download", "export")
	if wantDownload {
		status, rc, cleanup, err := m.openStream("GET", "/images/"+dockerEnc(key)+"/get", nil, "")
		if err != nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
			return
		}
		defer cleanup()
		if status < 200 || status >= 300 {
			small, _ := io.ReadAll(io.LimitReader(rc, 64*1024))
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker image save HTTP %d: %s", status, strings.TrimSpace(string(small)))})
			return
		}
		filename := strings.NewReplacer("/", "_", ":", "_").Replace(key) + ".tar"
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
		w.WriteHeader(200)
		_, _ = io.Copy(w, rc)
		return
	}
	tempName := "lucky-imgfs-" + randomHex(5)
	createBody := map[string]any{"Image": key, "Cmd": []any{"true"}, "Tty": false, "NetworkDisabled": true}
	status, b, err := m.doJSON("POST", fmt.Sprintf("/containers/create?name=%s", dockerEnc(tempName)), createBody)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "image": key})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker create HTTP %d: %s", status, string(b)), "image": key})
		return
	}
	created, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error(), "image": key})
		return
	}
	cid := dStr(created["Id"])
	archivePath := fmt.Sprintf("/containers/%s/archive?path=%s", dockerEnc(cid), dockerEnc(wantPath))
	astatus, abytes, aerr := m.doJSON("GET", archivePath, nil)
	_, _, _ = m.doJSON("DELETE", fmt.Sprintf("/containers/%s?force=true&v=0", dockerEnc(cid)), nil)
	if aerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": aerr.Error(), "image": key, "path": wantPath})
		return
	}
	if astatus < 200 || astatus >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker archive HTTP %d: %s", astatus, strings.TrimSpace(string(abytes))), "image": key, "path": wantPath})
		return
	}
	entries := dockerTarEntriesList(abytes, wantPath)
	writeJSON(w, 200, map[string]any{"ret": 0, "image": key, "path": wantPath, "entries": entries, "files": entries})
}

func (m *dockerManager) handleImageAction(w http.ResponseWriter, r *http.Request, key, action string) {
	img := dockerEnc(key)
	act := strings.ToLower(action)
	var result map[string]any
	var actErr error
	switch act {
	case "remove", "delete", "rm", "delete-by-id":
		status, b, err := m.doJSON("DELETE", fmt.Sprintf("/images/%s?force=true", img), nil)
		if err != nil {
			actErr = err
		} else if status >= 200 && status < 300 {
			result = map[string]any{"ret": 0, "action": "remove", "key": key}
		} else {
			actErr = fmt.Errorf("docker image remove HTTP %d: %s", status, string(b))
		}
	case "pull":
		fromImage, tag := dockerSplitImageTag(key)
		path := "/images/create?fromImage=" + dockerEnc(fromImage)
		if tag != "" {
			path += "&tag=" + dockerEnc(tag)
		}
		status, b, err := m.doJSON("POST", path, nil)
		if err != nil {
			actErr = err
		} else if status >= 200 && status < 300 {
			result = map[string]any{"ret": 0, "action": "pull", "output": string(b)}
		} else {
			actErr = fmt.Errorf("docker image pull HTTP %d: %s", status, string(b))
		}
	case "inspect":
		status, b, err := m.doJSON("GET", fmt.Sprintf("/images/%s/json", img), nil)
		if err != nil {
			actErr = err
		} else if v, jerr := dockerJSONMap(status, b); jerr != nil {
			actErr = jerr
		} else {
			result = map[string]any{"ret": 0, "image": v, "info": v}
		}
	default:
		actErr = fmt.Errorf("unsupported docker image action: %s", action)
	}
	if actErr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": actErr.Error(), "key": key, "action": act})
		return
	}
	writeJSON(w, 200, result)
}

var _ = os.Stat
var _ = url.QueryEscape

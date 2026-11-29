package engine

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"strings"
)

const maxImagePixels = 20_000_000

type imageBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *imageBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buffer.Len() {
		return 0, errors.New("image or command output exceeds byte limit")
	}
	return b.buffer.Write(p)
}

func validImageSize(w, h int) bool {
	return w > 0 && h > 0 && w <= 16384 && h <= 16384 && w <= maxImagePixels/h
}

func prepareImage(ctx context.Context, data []byte, in ComputerScreenshotInput) (ComputerScreenshotOutput, error) {
	var out ComputerScreenshotOutput
	if len(data) > maxScreenshotBytes {
		return out, errors.New("image exceeds byte limit")
	}
	cfg, source, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || !validImageSize(cfg.Width, cfg.Height) || (source != "png" && source != "jpeg") {
		return out, errors.New("expected a bounded PNG or JPEG image")
	}
	format := strings.ToLower(strings.TrimSpace(in.Format))
	if format == "jpg" {
		format = "jpeg"
	}
	if format == "" {
		format = source
	}
	if format != "png" && format != "jpeg" || in.JPEGQuality < 0 || in.JPEGQuality > 100 {
		return out, errors.New("expected PNG or JPEG with jpeg_quality between 1 and 100")
	}
	crop := ComputerUIBounds{Width: cfg.Width, Height: cfg.Height}
	if in.Crop != nil {
		crop = *in.Crop
	}
	if crop.X < 0 || crop.Y < 0 || crop.Width <= 0 || crop.Height <= 0 ||
		crop.X > cfg.Width-crop.Width || crop.Y > cfg.Height-crop.Height {
		return out, errors.New("crop is outside the image")
	}
	w, h := in.ResizeWidth, in.ResizeHeight
	if w < 0 || h < 0 || w > 16384 || h > 16384 {
		return out, errors.New("invalid resize dimensions")
	}
	switch {
	case w == 0 && h == 0:
		w, h = crop.Width, crop.Height
	case w == 0:
		w = max(1, h*crop.Width/crop.Height)
	case h == 0:
		h = max(1, w*crop.Height/crop.Width)
	case !in.Stretch:
		w, h = min(w, max(1, h*crop.Width/crop.Height)), min(h, max(1, w*crop.Height/crop.Width))
	}
	if !validImageSize(w, h) {
		return out, errors.New("resized image exceeds pixel limit")
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return out, errors.New("invalid image data")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if w != cfg.Width || h != cfg.Height || crop.Width != cfg.Width || crop.Height != cfg.Height {
		resized := image.NewNRGBA(image.Rect(0, 0, w, h))
		for y := range h {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			for x := range w {
				resized.Set(x, y, img.At(crop.X+(2*x+1)*crop.Width/(2*w), crop.Y+(2*y+1)*crop.Height/(2*h)))
			}
		}
		img, data = resized, nil
	}
	if data == nil || format != source {
		encoded := &imageBuffer{limit: maxScreenshotBytes}
		if format == "jpeg" {
			quality := in.JPEGQuality
			if quality == 0 {
				quality = 85
			}
			err = jpeg.Encode(encoded, img, &jpeg.Options{Quality: quality})
		} else {
			err = png.Encode(encoded, img)
		}
		if err != nil {
			return out, err
		}
		data = encoded.buffer.Bytes()
	}
	return ComputerScreenshotOutput{
		Data: data, MIMEType: "image/" + format, Width: w, Height: h,
		Frame: &ComputerFrame{RawWidth: cfg.Width, RawHeight: cfg.Height, Crop: crop},
	}, ctx.Err()
}

func (e *Engine) readImage(ctx context.Context, in FileReadImageInput) (ComputerScreenshotOutput, error) {
	file, _, err := e.secureOpenRead(in.Path)
	if err != nil {
		return ComputerScreenshotOutput{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxScreenshotBytes+1))
	if err != nil {
		return ComputerScreenshotOutput{}, err
	}
	out, err := prepareImage(ctx, data, ComputerScreenshotInput{})
	out.Frame = nil
	return out, err
}
